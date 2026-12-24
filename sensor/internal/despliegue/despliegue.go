// SPDX-License-Identifier: AGPL-3.0-only

// Package despliegue lleva los contenedores del sensor al estado que pide el
// plan: crea los que faltan, rehace los que han cambiado y retira los que ya
// no están. Solo toca contenedores con la etiqueta de Sugardaddy.
package despliegue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/accesos"
	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
	redpkg "github.com/kinomakino/sugardaddy/sensor/internal/red"
)

const (
	etiquetaTrampa = "sugardaddy.trampa"
	// Antes de la 0.8.0 la etiqueta era esta: sin leerla, el sensor no
	// reconocería sus trampas ya desplegadas y chocaría con sus puertos.
	etiquetaAntigua  = "sugardaddy.senuelo"
	etiquetaSensor   = "sugardaddy.sensor"
	etiquetaHuella   = "sugardaddy.huella"
	etiquetaFicheros = "sugardaddy.ficheros"
	// La trampa va con su disco de tamaño fijo (SEN-4, docs/diseno/discos-trampa.md).
	etiquetaDisco = "sugardaddy.disco"
	// Desde la 0.12.1 las trampas no se ven entre sí (ver docker.AsegurarRed).
	// Las redes tienen nombre nuevo para que cada trampa se rehaga sola en ellas.
	redTrampas   = "sugardaddy-trampas-aisladas"
	redConSalida = "sugardaddy-trampas-salida-aisladas"
	// Desde la 0.16.0, las trampas con el bloque red (modo «IP propia»)
	// van en su propia red macvlan, no en el puente aislado.
	redTrampasPropia = "sugardaddy-trampas-ip-propia"
)

// Redes de antes de la 0.12.1, en las que las trampas se veían entre sí. Se
// quitan cuando ya no tienen ningún contenedor.
var redesAntiguas = []string{"sugardaddy-trampas", "sugardaddy-trampas-salida"}

// Redes son las redes en las que el sensor pone sus trampas.
func Redes() []string { return []string{redTrampas, redConSalida} }

// Los nombres fijos de los puentes de esas redes en la máquina (SEN-5): la regla de
// INPUT del cortafuegos (cortafuegos.PrefijoPuenteTrampas + «+») los reconoce.
const (
	PuenteTrampas   = "sd-trampas0"
	PuenteConSalida = "sd-trampas1"
)

type Opciones struct {
	// Datos es la carpeta del sensor; los registros de cada trampa van en Datos/registros/<id>.
	Datos string
	// Escucha es la IP del anfitrión donde se publican los puertos.
	Escucha string
	// Desplazar suma este número a los puertos expuestos (en desarrollo, para no chocar con el 22 del Mac).
	Desplazar int
	// ImagenSonda es la imagen con la que se comprueba que las trampas no se
	// ven entre sí (la del propio sensor, con su orden «sondear»). Vacía: no se comprueba.
	ImagenSonda string
	// Paradas son las trampas que el sensor ha parado (p. ej. porque sus
	// registros pasaban de su cuota), con el aviso para el cliente: no se
	// arrancan ni se rehacen hasta que salen de aquí.
	Paradas map[string]string
	// DiscoLleno son las trampas cuyo disco propio está casi lleno, con el aviso
	// para el cliente (docs/diseno/espacio-trampas.md, red del sensor). Siguen en
	// marcha: el aviso las deja degradadas en la consola.
	DiscoLleno map[string]string
	// EnLaRed da, para un puerto del anfitrión que se publicaría en 0.0.0.0,
	// las direcciones de red de la máquina donde publicarlo en su lugar porque
	// algo local ya lo tiene (motor.Anfitrion.PublicarEn); nil o sin función:
	// en Escucha, como siempre.
	EnLaRed func(proto string, puerto int) []string
	// Direcciones son las IPv4 de red de la máquina (motor.Anfitrion), sin las
	// locales ni las de los puentes de Docker. Con Escucha en 0.0.0.0 son las
	// que rellenan ${sd.ipsAnfitrion}; vacías si el sensor aún no las midió.
	Direcciones []string
	// RedPropia es el modo «IP propia» de este sensor (desde la 0.16.0;
	// docs/diseno/red.md): la interfaz física y el rango propio elegidos por
	// quien instala el sensor, o el puente de banco con su IP fija. nil: el
	// sensor no trae el modo y las trampas que lo piden dan su error, nunca
	// van al puente aislado sin decir nada.
	RedPropia *RedPropia
	// Catalogo dice por qué no se puede arrancar una trampa que no está en el catálogo
	// de la versión firmada instalada ("" si se puede; SEN-3). nil: sin catálogo, como
	// siempre. Una que ya está en marcha sigue como estaba, con el aviso.
	Catalogo func(plan.TrampaPlan) (motivo string)
	// Retirada dice por qué no se puede arrancar ni dejar en marcha una trampa con esta imagen
	// ("" si se puede): la ha retirado SeguridadSI con una lista firmada (registro de imágenes
	// comprometido; herramientas/retirar-imagen.ts). nil: sin lista, como siempre.
	Retirada func(imagen string) (motivo string)
	// Caducada dice por qué no se puede arrancar ni dejar en marcha una trampa cuya
	// autorización ha caducado ("" si se puede): hoy, la de un partner con el certificado
	// caducado (catalogo.ReglaCaducadas). nil: nada caduca, como siempre.
	Caducada func(plan.TrampaPlan) (motivo string)
	// sinEscribir: config solo calcula, sin escribir los ficheros de la trampa en el
	// anfitrión (para decir dónde está una trampa que el catálogo rechaza).
	sinEscribir bool
	// Discos da a cada trampa un disco de tamaño fijo para sus registros y sus
	// carpetas escribibles, si la máquina puede (SEN-4, docs/diseno/discos-trampa.md).
	// nil: sin discos, como antes.
	Discos *discos.Gestor
}

// idValido: el id de una trampa sale de la consola y acaba en una ruta del anfitrión
// (Registros) y en el nombre del contenedor. La consola los da en minúsculas y con guiones;
// aquí basta con que no pueda salir de su carpeta (SEN-3).
var idValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// CodigoCatalogo y CodigoSalida son los códigos estables de los dos rechazos de SEN-3.
const (
	CodigoCatalogo = "catalogo.fuera"
	CodigoSalida   = "aislamiento.salida"
	CodigoID       = "plan.id"
	// CodigoEscucha: la trampa pide publicarse en una dirección que esta máquina no tiene.
	CodigoEscucha = "plan.escucha"
	// CodigoRetirada: su imagen la ha retirado SeguridadSI.
	CodigoRetirada = "imagen.retirada"
	// CodigoImagen: la imagen del manifiesto no es una referencia de imagen.
	CodigoImagen = "imagen.invalida"
	// CodigoCaducada: es de un partner cuyo certificado ha caducado.
	CodigoCaducada = "partner.caducado"
)

// errorConCodigo es un rechazo de config con su código estable para la consola.
type errorConCodigo struct{ codigo, texto string }

func (e *errorConCodigo) Error() string { return e.texto }

// escuchaDe da la dirección en la que se publica una trampa que pide una sola
// (plan.TrampaPlan.Escucha). La dirección la manda la consola y no va firmada:
// solo vale una IPv4 de las que el propio sensor ha medido en su máquina
// (nunca la local ni un puente de Docker, que DireccionesDeRed ya deja fuera)
// y, si el sensor publica en una fija, esa. Lo demás es un error con código, no
// un «en todas»: publicarla donde no se pidió es justo lo que se quería evitar.
func escuchaDe(o Opciones, s plan.TrampaPlan) (string, error) {
	pedida := strings.TrimSpace(s.Escucha)
	if pedida == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(pedida)
	if err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
		return "", &errorConCodigo{CodigoEscucha, fmt.Sprintf("decoy %s asks to listen on %q, which is not a usable IPv4 address", s.ID, recortar(pedida, 60))}
	}
	if o.Escucha != "" && o.Escucha != "0.0.0.0" {
		if o.Escucha != ip.String() {
			return "", &errorConCodigo{CodigoEscucha, fmt.Sprintf("decoy %s asks to listen on %s, but this sensor publishes only on %s", s.ID, ip, o.Escucha)}
		}
		return ip.String(), nil
	}
	if len(o.Direcciones) == 0 {
		return "", &errorConCodigo{CodigoEscucha, fmt.Sprintf("decoy %s asks to listen on %s and the sensor has not measured the addresses of its machine yet", s.ID, ip)}
	}
	if !slices.Contains(o.Direcciones, ip.String()) {
		return "", &errorConCodigo{CodigoEscucha, fmt.Sprintf("decoy %s asks to listen on %s, which is not an address of this machine (%s)", s.ID, ip, strings.Join(o.Direcciones, ", "))}
	}
	return ip.String(), nil
}

func recortar(t string, n int) string {
	if len(t) <= n {
		return t
	}
	return t[:n]
}

type Estado struct {
	ID    string `json:"id"`
	Donde string `json:"donde"`
	// Codigo estable (fase.causa) del fallo, si lo hay. Desde la 0.13.1; las
	// consolas anteriores lo ignoran y ven el mismo código al principio de Donde.
	Codigo string `json:"codigo,omitempty"`
	// Avisos: los códigos de lo que hay que saber de una trampa que funciona (sin
	// disco propio, disco.sin-loop…). Su texto va también en Donde.
	Avisos []string `json:"avisos,omitempty"`
}

func recortarID(id string) string {
	if len(id) > 64 {
		return id[:64]
	}
	return id
}

// Lo que puede tardar el motor en dar la lista de contenedores: si no la da
// en este tiempo, no responde.
const esperaMotor = time.Minute

// Registros es la carpeta de registros de una trampa, donde la lee el sensor: en su
// disco si su contenedor va con él; si no, en la carpeta del sensor. Sin el disco
// montado, la de su disco no existe y no se lee nada: no se confunde con otra.
func Registros(o Opciones, id string) string {
	if o.Discos != nil && o.Discos.Usa(id) {
		return discos.Registros(o.Datos, id)
	}
	return registrosAnfitrion(o, id)
}

// CarpetaRegistros es una de las carpetas donde puede haber registros de una trampa.
type CarpetaRegistros struct {
	Dir     string
	EnDisco bool
}

// CarpetasRegistros da todas las carpetas donde puede haber registros de la trampa:
// la de la máquina y, si el sensor da discos, la de su disco; la que usa ahora su
// contenedor, la última. El sensor lee las dos, cada una desde su posición: cuando la
// trampa pasa de una a otra (se rehace con disco o sin él), lo que quedaba por leer en
// la de antes no se pierde y la de ahora no se vuelve a leer desde el principio.
func CarpetasRegistros(o Opciones, id string) []CarpetaRegistros {
	anfitrion := CarpetaRegistros{Dir: registrosAnfitrion(o, id)}
	if o.Discos == nil {
		return []CarpetaRegistros{anfitrion}
	}
	disco := CarpetaRegistros{Dir: discos.Registros(o.Datos, id), EnDisco: true}
	if o.Discos.Usa(id) {
		return []CarpetaRegistros{anfitrion, disco}
	}
	return []CarpetaRegistros{disco, anfitrion}
}

// registrosAnfitrion: la carpeta de registros de una trampa sin disco.
func registrosAnfitrion(o Opciones, id string) string {
	return filepath.Join(o.Datos, "registros", id)
}

// prefijoVolumenDisco: los volúmenes de las escribibles que están en el disco de su
// trampa. Con «_», que no cabe en el id de un sensor ni de una trampa: no se
// confunden con los de antes (sd-<sensor>-<id>-<i>).
const prefijoVolumenDisco = "sd_disco_"

func volumenDisco(sensor, id string, i int) string {
	return fmt.Sprintf("%s%s_%s_%d", prefijoVolumenDisco, sensor, id, i)
}

// licenciaFichero es dónde se guarda, en el anfitrión, la licencia de pago que
// se monta en las trampas.
func licenciaFichero(o Opciones) string {
	return filepath.Join(o.Datos, "licencia.json")
}

var hueco = regexp.MustCompile(`\$\{([^}]*)\}`)

// rutaLicenciaTrampa es donde se monta la licencia de pago dentro de cada
// trampa, de solo lectura. Tiene que coincidir con licencia.RutaPorDefecto
// (modulos/comun/licencia), que es lo que el binario de la trampa de pago lee
// al arrancar. No se importa de allí para no atar el sensor a ese módulo.
const rutaLicenciaTrampa = "/sugardaddy/licencia.json"

// config traduce una trampa del plan a la petición de creación de Docker.
// Todo lo que endurece el contenedor está aquí y no depende del manifiesto:
// un módulo puede pedir menos aislamiento, nunca quitar estos mínimos.
// licenciaRuta es el fichero del anfitrión con la licencia de pago, que se monta
// de solo lectura en la trampa; vacía si el nodo no tiene licencia.
//
// conDisco: sus registros y sus escribibles van en su disco (SEN-4). Sin el disco
// montado, ninguna de las dos carpetas existe y Docker no arranca la trampa (un
// montaje bind sin origen es un error, y lo mismo el volumen que es una carpeta
// del disco): ni tras un reinicio de la máquina, antes de que el sensor lo monte,
// escribe nada en el disco de la máquina. Por eso puede seguir con unless-stopped.
// volumenesImagen son los VOLUME que declara su imagen: con disco, los que la
// trampa no monta van también a él (si no, Docker les pondría un volumen anónimo
// en el disco de la máquina, sin tope).
func config(o Opciones, sensor, licenciaRuta string, s plan.TrampaPlan, conDisco bool, volumenesImagen []string) (map[string]any, []string, error) {
	c, a := s.Manifiesto.Contenedor, s.Manifiesto.Aislamiento
	if c == nil || a == nil {
		return nil, nil, fmt.Errorf("decoy %s is missing its container or isolation", s.ID)
	}
	// La imagen va al motor por su API (JSON y ruta escapada, nunca argv): aun así, lo
	// que no sea una referencia de imagen no se pide (auditoría del 2026-11-24, S-05).
	if !docker.ReferenciaValida(c.Imagen) {
		return nil, nil, &errorConCodigo{CodigoImagen, fmt.Sprintf("decoy %s has an image that is not a valid image reference", s.ID)}
	}

	// La dirección propia de esta trampa, si pide una sola de las de la máquina.
	escucha, err := escuchaDe(o, s)
	if err != nil {
		return nil, nil, err
	}

	rellenar := func(t string) string {
		return hueco.ReplaceAllStringFunc(t, func(h string) string {
			nombre := h[2 : len(h)-1]
			if nombre == "sd.desplazamiento" {
				// Lo que el nodo suma a los puertos fijos: la trampa que anuncia uno (el
				// modo pasivo del FTP) tiene que anunciar el que de verdad se publica.
				return strconv.Itoa(o.Desplazar)
			}
			if nombre == "sd.marca" {
				// Solo hex: lo que no lo sea no llega al entorno de la trampa.
				if esHex64(s.Marca) {
					return s.Marca
				}
				return ""
			}
			if nombre == "sd.migas" {
				if esMigas(s.Migas) {
					return s.Migas
				}
				return ""
			}
			if nombre == "sd.accesos" {
				// Las claves se quedan en el sensor: la trampa recibe la ruta del
				// socket por el que pregunta (accesos.Socket, en su carpeta de
				// registros). Sin claves, nada: no acepta ningún acceso.
				if esAccesos(s.Accesos) {
					return path.Join(c.Registros, accesos.Socket)
				}
				return ""
			}
			if nombre == "sd.mundo" {
				if esMundo(s.Mundo) {
					return s.Mundo
				}
				return ""
			}
			if nombre == "sd.ipsAnfitrion" {
				// La que anuncia es por la que le llegan: la suya, si tiene una.
				if escucha != "" {
					return escucha
				}
				return ipsAnfitrion(o)
			}
			return textoDeParametro(s.Parametros[nombre])
		})
	}

	var entorno []string
	for k, v := range c.Entorno {
		switch v := v.(type) {
		case string:
			entorno = append(entorno, k+"="+rellenar(v))
		case map[string]any:
			// {segun: parámetro, valores: {opción: valor}}: el valor de la opción elegida.
			segun, _ := v["segun"].(string)
			valores, _ := v["valores"].(map[string]any)
			if x, ok := valores[textoDeParametro(s.Parametros[segun])].(string); ok {
				entorno = append(entorno, k+"="+x)
			}
		}
	}
	sort.Strings(entorno)

	// El modo «IP propia» (docs/diseno/red.md): solo la trampa con el bloque
	// red. Su tráfico no pasa por el puente del anfitrión: la trampa ESTÁ en
	// el segmento del cliente con su propia IP, sin NAT, y los puertos no se
	// publican (macvlan no publica puertos: la IP ES la trampa).
	var ipPropia string
	expuestos := map[string]any{}
	publicados := map[string]any{}
	var donde []string
	if s.Manifiesto.Red != nil {
		// Defensa en profundidad (hallazgo 11): el esquema de la consola
		// cierra el valor con `const: ip-propia`, pero el sensor no se fía
		// de quien firma el manifiesto — solo entiende UN modo de red. El
		// capturar se valida igual de fuerte, al compilarlo a BPF.
		if s.Manifiesto.Red.Modo != "ip-propia" {
			return nil, nil, fmt.Errorf("decoy %s has network mode %q and the sensor only understands ip-propia (docs/diseno/red.md §1)", s.ID, s.Manifiesto.Red.Modo)
		}
		ipPropia, err = IPPropia(o, s)
		if err != nil {
			return nil, nil, err
		}
	} else {
		for _, p := range c.Puertos {
			if p.Si != "" && !encendido(s.Parametros[p.Si]) {
				continue
			}
			clave := fmt.Sprintf("%d/%s", p.Interno, p.Protocolo)
			anfitrion, err := puerto(p.Expuesto, rellenar, o.Desplazar)
			if err != nil {
				return nil, nil, err
			}
			expuestos[clave] = map[string]any{}
			ips := []string{o.Escucha}
			if escucha != "" {
				// Solo en la suya: ni en las demás de la máquina ni en la local.
				ips = []string{escucha}
			} else if o.Escucha == "0.0.0.0" && o.EnLaRed != nil {
				if en := o.EnLaRed(p.Protocolo, anfitrion); len(en) > 0 {
					ips = en
				}
			}
			var enlaces []map[string]string
			for _, ip := range ips {
				enlaces = append(enlaces, map[string]string{"HostIp": ip, "HostPort": fmt.Sprint(anfitrion)})
				donde = append(donde, fmt.Sprintf("%s:%d", ip, anfitrion))
			}
			publicados[clave] = enlaces
		}
	}

	registros := registrosAnfitrion(o, s.ID)
	if conDisco {
		registros = discos.Registros(o.Datos, s.ID)
	}
	montajes := []map[string]any{{
		"Type": "bind", "Source": registros, "Target": c.Registros,
	}}
	// Los ficheros de configuración se escriben en el anfitrión y entran de solo
	// lectura. Su contenido va en la huella: si cambia, el contenedor se rehace.
	contenidos := sha256.New()
	for i, f := range c.Ficheros {
		origen := filepath.Join(o.Datos, "config", s.ID, fmt.Sprint(i))
		texto := rellenar(f.Contenido)
		if !o.sinEscribir {
			if err := escribirFichero(origen, texto); err != nil {
				return nil, nil, err
			}
		}
		contenidos.Write([]byte(texto + "\x00"))
		montajes = append(montajes, map[string]any{
			"Type": "bind", "Source": origen, "Target": f.Destino, "ReadOnly": true,
		})
	}
	// La licencia de pago, de solo lectura, en ruta fija, solo en las trampas de
	// pago (la consola lo dice en el plan): en Cowrie o en una gratis solo
	// serviría para que quien la tome lea el nombre del cliente y sus módulos
	// (SEN-9). Con una consola anterior, que no lo dice, en todas. La ruta del
	// anfitrión es constante, así que reemitir la licencia (mismo fichero,
	// contenido nuevo) no rehace la trampa; que una copia envejezca se apoya en
	// que la trampa relea al reiniciarse.
	if licenciaRuta != "" && (s.Licencia == nil || *s.Licencia) {
		montajes = append(montajes, map[string]any{
			"Type": "bind", "Source": licenciaRuta, "Target": rutaLicenciaTrampa, "ReadOnly": true,
		})
	}
	for i, ruta := range c.Escribibles {
		// Con etiquetas, para encontrarlos y borrarlos al retirar la trampa
		// aunque su contenedor ya no esté.
		etiquetas := map[string]string{etiquetaSensor: sensor, etiquetaTrampa: s.ID}
		v := map[string]any{
			"Type": "volume", "Source": fmt.Sprintf("sd-%s-%s-%d", sensor, s.ID, i), "Target": ruta,
			"VolumeOptions": map[string]any{"Labels": etiquetas},
		}
		if conDisco {
			// Un volumen que es su carpeta del disco: Docker lo llena la primera vez
			// con lo que trae la imagen (con su dueño), como cualquier volumen.
			v["Source"] = volumenDisco(sensor, s.ID, i)
			v["VolumeOptions"] = map[string]any{"Labels": etiquetas, "DriverConfig": map[string]any{
				"Name":    "local",
				"Options": map[string]string{"type": "none", "o": "bind", "device": discos.Escribible(o.Datos, s.ID, i)},
			}}
		}
		montajes = append(montajes, v)
	}
	if conDisco {
		for _, ruta := range sinMontar(volumenesImagen, objetivosFijos(s, licenciaRuta)) {
			carpeta := discos.CarpetaImagen(ruta)
			montajes = append(montajes, map[string]any{
				"Type": "volume", "Source": prefijoVolumenDisco + sensor + "_" + s.ID + "_" + carpeta, "Target": ruta,
				"VolumeOptions": map[string]any{
					"Labels": map[string]string{etiquetaSensor: sensor, etiquetaTrampa: s.ID},
					"DriverConfig": map[string]any{
						"Name":    "local",
						"Options": map[string]string{"type": "none", "o": "bind", "device": filepath.Join(discos.Dir(o.Datos, s.ID), carpeta)},
					},
				},
			})
		}
	}

	red := redTrampas
	if a.Salida {
		red = redConSalida
	}
	cfg := map[string]any{
		"Image":        c.Imagen,
		"Env":          entorno,
		"ExposedPorts": expuestos,
		"Labels":       etiquetasTrampa(s.ID, sensor, hex.EncodeToString(contenidos.Sum(nil)[:8]), conDisco),
		"HostConfig": map[string]any{
			"NetworkMode":    red,
			"PortBindings":   publicados,
			"ReadonlyRootfs": a.SoloLectura,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges"},
			"Memory":         memoriaTrampa(a.MemoriaMb),
			// Sin swap de más: en un anfitrión con swap, el tope de memoria es el real.
			"MemorySwap":    memoriaTrampa(a.MemoriaMb),
			"NanoCpus":      nanoCPUTrampa(a.CPU),
			"CpuShares":     docker.PesoCPUTrampa,
			"PidsLimit":     256,
			"Mounts":        montajes,
			"RestartPolicy": map[string]string{"Name": "unless-stopped"},
			"Tmpfs":         map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
			"LogConfig":     docker.RegistrosAcotados(),
		},
	}
	if s.Manifiesto.Red != nil {
		host := cfg["HostConfig"].(map[string]any)
		red = redPropiaDe(o)
		host["NetworkMode"] = red
		// La trampa que pide capturar NO lleva NET_RAW ni va como root
		// (docs/diseno/aislamiento-trampas.md §3): el enchufe crudo lo abre su
		// acompañante de captura (asegurarCaptura), que comparte su espacio de
		// red, engancha y candada el BPF y le pasa las tramas por un enchufe
		// Unix abstracto (de ese espacio de red, nadie más lo ve). Lo que la
		// trampa manda de vuelta solo sale si es suyo (su MAC). Así una trampa
		// tomada no puede leer ni inyectar en el segmento. NET_ADMIN jamás.
		if capturar := rellenar(s.Manifiesto.Red.Capturar); capturar != "" {
			bpf, err := redpkg.CompilarBPF(capturar)
			if err != nil {
				return nil, nil, fmt.Errorf("the decoy capture filter (%s) is not valid: %v", capturar, err)
			}
			entorno = append(entorno, "SD_RED_BPF="+bpf, "SD_ENLACE="+EnlaceAcompanante)
			// el append puede mudar el slice: el mapa se queda con el nuevo.
			cfg["Env"] = entorno
		}
		// La IP propia elegida (sondeada en producción, fija en el banco):
		// en la huella, para que la trampa se rehaga si cambia.
		cfg["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{
			red: map[string]any{
				"IPAMConfig": map[string]string{"IPv4Address": ipPropia},
				"Aliases":    []string{s.ID},
			},
		}}
		donde = []string{"IP propia " + ipPropia}
	}
	return cfg, donde, nil
}

// cpuTrampaPorDefecto: la CPU de una trampa cuyo manifiesto no la dice. Sin
// tope, una trampa tomada podría comerse la CPU del sensor y de la consola.
const cpuTrampaPorDefecto = 0.5

// Los topes del tope: lo que pide un manifiesto (que con catálogo firmado es el firmado, pero un
// nodo montado a mano no lo tiene) se acota; las trampas del catálogo piden hasta 256 MB y 0,5 CPU.
const (
	memoriaTrampaPorDefectoMb = 128
	memoriaTrampaMaximaMb     = 1024
	cpuTrampaMaxima           = 2.0
)

// memoriaTrampa: el tope de memoria de una trampa en bytes, nunca «sin tope» (0, que en Docker
// es ilimitado) ni más del máximo.
func memoriaTrampa(mb int) int64 {
	if mb <= 0 {
		mb = memoriaTrampaPorDefectoMb
	}
	return int64(min(mb, memoriaTrampaMaximaMb)) << 20
}

// nanoCPUTrampa: el tope de CPU de una trampa, nunca «sin tope» (0) ni más del máximo.
func nanoCPUTrampa(cpu float64) int64 {
	if cpu <= 0 || cpu != cpu { // NaN
		cpu = cpuTrampaPorDefecto
	}
	return int64(min(cpu, cpuTrampaMaxima) * 1e9)
}

// objetivosFijos: dónde monta config algo en la trampa, además de los VOLUME de su imagen.
func objetivosFijos(s plan.TrampaPlan, licenciaRuta string) []string {
	c := s.Manifiesto.Contenedor
	if c == nil {
		return nil
	}
	t := []string{c.Registros, "/tmp"}
	for _, f := range c.Ficheros {
		t = append(t, f.Destino)
	}
	if licenciaRuta != "" && (s.Licencia == nil || *s.Licencia) {
		t = append(t, rutaLicenciaTrampa)
	}
	return append(t, c.Escribibles...)
}

// sinMontar: los VOLUME de la imagen que no tienen ya un montaje justo ahí (Docker
// les pondría un volumen anónimo aunque haya montajes más adentro), sin repetir y
// ordenados: la huella no cambia de una vuelta a otra.
func sinMontar(volumenes, objetivos []string) []string {
	puestos := map[string]bool{}
	for _, t := range objetivos {
		puestos[filepath.Clean(t)] = true
	}
	var r []string
	for _, v := range volumenes {
		if v = filepath.Clean(v); filepath.IsAbs(v) && !puestos[v] && !slices.Contains(r, v) {
			r = append(r, v)
		}
	}
	sort.Strings(r)
	return r
}

// carpetasImagen: las carpetas del disco para los VOLUME de la imagen que la trampa no monta.
func carpetasImagen(s plan.TrampaPlan, licenciaRuta string, volumenesImagen []string) []string {
	var r []string
	for _, ruta := range sinMontar(volumenesImagen, objetivosFijos(s, licenciaRuta)) {
		r = append(r, discos.CarpetaImagen(ruta))
	}
	return r
}

// Lo que declara como VOLUME cada imagen (fijada por digest: no cambia), por si la
// trampa no lo monta: así no se pregunta al motor en cada vuelta.
var volumenesDe = struct {
	sync.Mutex
	en map[string][]string
}{en: map[string][]string{}}

// volumenesDeImagen: los VOLUME que declara una imagen local. Un error que no es
// «no está» deja la trampa como esté: sin saberlos, su huella cambiaría.
func volumenesDeImagen(ctx context.Context, d *docker.Cliente, imagen string) ([]string, error) {
	volumenesDe.Lock()
	v, ya := volumenesDe.en[imagen]
	volumenesDe.Unlock()
	if ya {
		return v, nil
	}
	if !docker.ReferenciaValida(imagen) {
		return nil, nil // config la rechaza con su código: no se pregunta al motor
	}
	i, err := d.InspeccionarImagen(ctx, imagen)
	if err != nil {
		return nil, err
	}
	cfg, _ := i["Config"].(map[string]any)
	vols, _ := cfg["Volumes"].(map[string]any)
	v = []string{}
	for ruta := range vols {
		v = append(v, ruta)
	}
	sort.Strings(v)
	if strings.Contains(imagen, "@sha256:") {
		volumenesDe.Lock()
		volumenesDe.en[imagen] = v
		volumenesDe.Unlock()
	}
	return v, nil
}

func etiquetasTrampa(id, sensor, ficheros string, conDisco bool) map[string]string {
	e := map[string]string{etiquetaTrampa: id, etiquetaSensor: sensor, etiquetaFicheros: ficheros}
	if conDisco {
		e[etiquetaDisco] = "1"
	}
	return e
}

func huella(cfg map[string]any) string {
	b, _ := json.Marshal(cfg)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// reloj: la hora con la que se mira la caducidad de la licencia (las pruebas la fijan).
var reloj = time.Now

// licenciaCaducada lee, sin verificarla (el sensor es abierto: la comprueba la trampa), la
// caducidad de la licencia que manda la consola. Solo sirve para no rehacer una trampa de
// pago nueva o cambiada: con la licencia caducada, lo desplegado sigue como está (la trampa
// arranca hasta la fecha firmada funcionaHasta, que comprueba ella) y no se despliega ni se
// cambia ninguna de pago. Si no se entiende, no está caducada.
func licenciaCaducada(sobre json.RawMessage, ahora time.Time) bool {
	var f struct {
		Licencia string `json:"licencia"`
	}
	if len(sobre) == 0 || json.Unmarshal(sobre, &f) != nil {
		return false
	}
	var l struct {
		Caduca string `json:"caduca"`
	}
	if json.Unmarshal([]byte(f.Licencia), &l) != nil {
		return false
	}
	caduca, err := time.Parse(time.RFC3339, l.Caduca)
	return err == nil && caduca.Before(ahora)
}

// dePago: la consola dice que es de pago (una anterior no lo dice, y entonces no se frena
// nada por la licencia).
func dePago(s plan.TrampaPlan, licenciaRuta string) bool {
	return licenciaRuta != "" && s.Licencia != nil && *s.Licencia
}

// Aplicar reconcilia y devuelve dónde ha quedado cada trampa. Nada de lo
// que falle (una red, una imagen) quita una trampa que ya funciona ni impide
// retirar las que salen del plan. Un fallo general del motor (no responde,
// no deja o es demasiado antiguo) es un *docker.ErrMotor, y cada trampa del
// plan lo lleva en su estado (menos las paradas por el sensor, que siguen
// diciendo por qué): la consola tiene que saberlo de todas.
func Aplicar(ctx context.Context, d *docker.Cliente, o Opciones, p plan.Plan) ([]Estado, error) {
	empezarVueltaSondeo(time.Now())
	// El nombre del sensor acaba en filtros de etiquetas y en nombres de contenedores,
	// volúmenes y discos: con la forma de un id, o no se toca nada.
	if !SensorValido(p.Sensor) {
		err := fmt.Errorf("the plan names an invalid sensor %q", recortarTexto(p.Sensor, 80))
		estados := make([]Estado, 0, len(p.Trampas))
		for _, s := range p.Trampas {
			estados = append(estados, Estado{ID: s.ID, Donde: "error: " + err.Error()})
		}
		return estados, err
	}
	// Solo los contenedores de ESTE sensor: en la misma máquina puede haber
	// otros sensores, y lo suyo no es asunto de este.
	ctxLista, cancelar := context.WithTimeout(ctx, esperaMotor)
	existentes, err := d.ListarConEtiqueta(ctxLista, etiquetaSensor+"="+p.Sensor)
	cancelar()
	if err != nil {
		fallo := d.Clasificar(err)
		estados := make([]Estado, 0, len(p.Trampas))
		for _, s := range p.Trampas {
			// Una trampa que ha parado el sensor sigue parada aunque el motor
			// falle: si su estado llevara el fallo, la consola la daría por
			// activa. El fallo le llega igual, en las demás y en el bloque motor.
			if aviso, parada := o.Paradas[s.ID]; parada {
				estados = append(estados, Estado{ID: s.ID, Donde: prefijoParada + aviso})
				continue
			}
			estados = append(estados, Estado{ID: s.ID, Donde: "error: " + fallo.Codigo + ": " + fallo.Texto, Codigo: fallo.Codigo})
		}
		return estados, fallo
	}
	porID := map[string]docker.Contenedor{}
	for _, c := range existentes {
		id := c.Labels[etiquetaTrampa]
		if id == "" {
			id = c.Labels[etiquetaAntigua]
		}
		porID[id] = c
	}
	quedan := map[string]bool{}
	for _, s := range p.Trampas {
		quedan[s.ID] = true
	}

	var fallos []error

	// Los discos de las trampas (SEN-4, docs/diseno/discos-trampa.md): si esta
	// máquina puede, cada trampa va con el suyo. Se averigua antes que nada (una
	// vez), para no rehacer ninguna trampa antes de saberlo.
	maquina := ""
	if o.Discos != nil {
		maquina = o.Discos.Maquina(ctx, p.Sensor, len(p.Trampas) > 0)
		o.Discos.Olvidar(quedan)
	}

	// La licencia de pago, si el nodo la tiene, se escribe una vez y se monta en
	// cada trampa. Se escribe en el sitio (os.WriteFile trunca) para que una
	// trampa ya en marcha vea el contenido nuevo al reiniciarse, sin rehacerse.
	// Sin licencia (edición gratis) se borra la que quedara: las gratis siguen
	// igual y una de pago dejaría de arrancar en su próximo redespliegue.
	licenciaRuta := licenciaFichero(o)
	if len(p.Licencia) > 0 {
		if err := escribirFichero(licenciaRuta, string(p.Licencia)); err != nil {
			fallos = append(fallos, fmt.Errorf("writing the license: %w", err))
			licenciaRuta = ""
		}
	} else {
		// Si ya es de root (sd-motor la adopta al montarla), el sensor no la puede
		// borrar: se vacía, y no se monta.
		if err := os.Remove(licenciaRuta); err != nil && !errors.Is(err, fs.ErrNotExist) {
			_ = escribirFichero(licenciaRuta, "")
		}
		licenciaRuta = ""
	}
	caducada := licenciaRuta != "" && licenciaCaducada(p.Licencia, reloj())

	// Primero lo que sale del plan: retirar no depende de redes ni de
	// imágenes, y lo que no se pueda retirar se reintenta en la vuelta
	// siguiente sin parar a las demás.
	for id, c := range porID {
		if quedan[id] {
			continue
		}
		if err := borrar(ctx, d, c.ID); err != nil {
			fallos = append(fallos, fmt.Errorf("retirar %s: %w", id, err))
		}
		_ = borrar(ctx, d, nombreCaptura(p.Sensor, id))
	}
	// Lo que escribió el atacante en ellas (sesiones, claves) se va con la
	// trampa, también si su contenedor ya no estaba.
	if err := borrarVolumenesRetirados(ctx, d, p.Sensor, quedan, porID); err != nil {
		fallos = append(fallos, err)
	}
	// Y su disco: si no está montado (tras un reinicio) lo borra el sensor; si lo
	// está, el auxiliar, junto con lo que haya que montar.
	var retirarDiscos []string
	if o.Discos != nil {
		for _, id := range o.Discos.Presentes() {
			if !quedan[id] && !o.Discos.RetirarSinAuxiliar(id) {
				retirarDiscos = append(retirarDiscos, id)
			}
		}
	}

	// Las redes. Si una no se puede preparar (sin subredes libres, por
	// ejemplo), las trampas que ya están en marcha siguen como están. Si el
	// motor no confirma sus opciones (Podman), cada trampa lo dice.
	errRed, garantizada := map[string]error{}, map[string]bool{}
	garantizada[redTrampas], errRed[redTrampas] = d.AsegurarRed(ctx, redTrampas, PuenteTrampas, false)
	for _, s := range p.Trampas {
		if redDe(o, s) == redConSalida {
			garantizada[redConSalida], errRed[redConSalida] = d.AsegurarRed(ctx, redConSalida, PuenteConSalida, true)
			break
		}
	}
	// La red macvlan de las trampas con IP propia, sobre la interfaz física
	// del segmento del cliente (docs/diseno/red.md §4). En el banco no se
	// toca: la red de banco la crea quien lanza la prueba, con su subred.
	for _, s := range p.Trampas {
		if s.Manifiesto.Red == nil || o.RedPropia == nil || o.RedPropia.Puente != "" {
			continue
		}
		garantizada[redTrampasPropia], errRed[redTrampasPropia] = d.AsegurarRedPropia(ctx, redTrampasPropia, o.RedPropia.Interfaz, o.RedPropia.Rango)
		break
	}

	estados := []Estado{}
	porRed := map[string]int{}
	// Las trampas que van sin disco y por qué (disco.sin-loop…): lo dice su estado.
	sinDisco := map[string]string{}
	// Las que esperan a que el auxiliar monte su disco, que va una sola vez al final.
	var pendientes []pendiente
	// crear crea y arranca el contenedor de una trampa. Con disco, nunca sin él montado.
	crear := func(s plan.TrampaPlan, cfg map[string]any, aqui string, conDisco bool, nec discos.Montaje) Estado {
		if !conDisco {
			if err := prepararRegistros(o, s.ID); err != nil {
				return Estado{ID: s.ID, Donde: "error: log folder: " + err.Error()}
			}
		} else if !o.Discos.Listo(nec) {
			return Estado{ID: s.ID, Donde: "error: its disk is not mounted", Codigo: discos.CodigoError}
		}
		man, _ := json.Marshal(s.Manifiesto)
		id, err := d.CrearTrampa(ctx, "sd-"+p.Sensor+"-"+s.ID, cfg, man)
		if err == nil {
			err = d.Arrancar(ctx, id)
		}
		if err != nil {
			return Estado{ID: s.ID, Donde: "error: " + err.Error(), Codigo: codigoMotor(err)}
		}
		if err := asegurarCaptura(ctx, d, o, p.Sensor, s.ID, id, cfg); err != nil {
			return Estado{ID: s.ID, Donde: "error: capture companion: " + err.Error(), Codigo: codigoMotor(err)}
		}
		if o.Discos != nil {
			o.Discos.Usar(s.ID, conDisco)
		}
		if s.Manifiesto.Red != nil {
			// La MAC del contenedor recién creado, para el vigilante ARP
			// (hallazgo 1: no dar por reclamo el ARP de una trampa propia).
			apuntarMAC(ctx, d, id, s.ID)
		} else {
			// para las sondas de aislamiento van solo las del puente:
			// las de IP propia comparten segmento por diseño.
			porRed[redDe(o, s)]++
		}
		return Estado{ID: s.ID, Donde: aqui}
	}
	for _, s := range p.Trampas {
		if !idValido.MatchString(s.ID) || strings.Contains(s.ID, "..") {
			estados = append(estados, Estado{ID: recortarID(s.ID), Donde: "error: invalid decoy identifier", Codigo: CodigoID})
			continue
		}
		c, existe := porID[s.ID]
		// Dónde lee el sensor sus registros: donde los escribe su contenedor de ahora.
		discoAhora := existe && c.Labels[etiquetaDisco] == "1"
		if o.Discos != nil && existe {
			o.Discos.Usar(s.ID, discoAhora)
		}
		if aviso, parada := o.Paradas[s.ID]; parada {
			// Si sigue en marcha (el sensor se reinició o no la pudo parar), se para.
			if existe && c.State == "running" {
				if err := parar(ctx, d, c.ID); err != nil {
					fallos = append(fallos, fmt.Errorf("parar %s: %w", s.ID, err))
				}
			}
			// Parada, su disco sigue montado: el sensor tiene que leerla para dejarla volver.
			if discoAhora && maquina == discos.CodigoFijo && !o.Discos.Montado(s.ID) {
				pendientes = append(pendientes, pendiente{i: -1, s: s, montar: true, nec: necesidad(s, "", nil)})
			}
			estados = append(estados, Estado{ID: s.ID, Donde: prefijoParada + aviso})
			continue
		}
		// Una imagen retirada por SeguridadSI no se arranca, y la que ya está en marcha se quita:
		// puede ser lo que subió un tercero al registro.
		if o.Retirada != nil && s.Manifiesto.Contenedor != nil {
			if motivo := o.Retirada(s.Manifiesto.Contenedor.Imagen); motivo != "" {
				if existe {
					if err := borrar(ctx, d, c.ID); err != nil {
						fallos = append(fallos, fmt.Errorf("retirar %s: %w", s.ID, err))
					}
					_ = borrar(ctx, d, nombreCaptura(p.Sensor, s.ID))
				}
				estados = append(estados, Estado{ID: s.ID, Donde: "error: " + motivo, Codigo: CodigoRetirada})
				continue
			}
		}
		// La de un partner con el certificado caducado se para y se quita, como una retirada:
		// lo que la autorizaba ya no vale. Vuelve sola con el plan cuando lo renueve.
		if o.Caducada != nil {
			if motivo := o.Caducada(s); motivo != "" {
				if existe {
					if err := borrar(ctx, d, c.ID); err != nil {
						fallos = append(fallos, fmt.Errorf("parar %s: %w", s.ID, err))
					}
					_ = borrar(ctx, d, nombreCaptura(p.Sensor, s.ID))
				}
				estados = append(estados, Estado{ID: s.ID, Donde: "error: " + motivo, Codigo: CodigoCaducada})
				continue
			}
		}
		// Ninguna trampa sale a internet (SEN-3): ninguna lo usa, y con NAT de salida una
		// consola tomada tendría un contenedor con salida en cada VLAN con sensor.
		if s.Manifiesto.Aislamiento != nil && s.Manifiesto.Aislamiento.Salida {
			estados = append(estados, Estado{ID: s.ID, Donde: "error: decoys may not reach the internet (isolation.outbound)", Codigo: CodigoSalida})
			continue
		}
		conDisco := maquina == discos.CodigoFijo && o.Discos.Fallo(s.ID) == ""
		if o.Discos != nil && !conDisco {
			if porque := codigoSinDisco(maquina, o.Discos.Fallo(s.ID)); porque != "" {
				sinDisco[s.ID] = porque
			}
		}
		// Con disco, los VOLUME de su imagen que no monta van también a él.
		var volsImagen []string
		var errImagen error
		if conDisco && s.Manifiesto.Contenedor != nil {
			// Sin la imagen aún (se descarga más abajo) no se saben, pero tampoco se
			// creará el contenedor hasta tenerla.
			volsImagen, errImagen = volumenesDeImagen(ctx, d, s.Manifiesto.Contenedor.Imagen)
			if docker.NoExiste(errImagen) {
				errImagen = nil
			}
		}
		// El catálogo se mira antes de escribir nada: config escribe los ficheros de la trampa
		// en el anfitrión, y la que está en marcha los ve al momento (A2 de la revisión).
		if o.Catalogo != nil {
			if motivo := o.Catalogo(s); motivo != "" {
				// La que ya está en marcha salió de un manifiesto que valía: sigue como estaba.
				if existe && c.State == "running" {
					calcular := o
					calcular.sinEscribir = true
					aqui := "running"
					if _, donde, err := config(calcular, p.Sensor, licenciaRuta, s, conDisco, volsImagen); err == nil {
						aqui = strings.Join(donde, ", ")
					}
					estados = append(estados, Estado{ID: s.ID, Donde: aqui + " · warning: " + motivo + "; it keeps running as before", Codigo: CodigoCatalogo})
				} else {
					estados = append(estados, Estado{ID: s.ID, Donde: "error: " + motivo, Codigo: CodigoCatalogo})
				}
				continue
			}
		}
		nec := necesidad(s, licenciaRuta, volsImagen)
		cfg, donde, err := config(o, p.Sensor, licenciaRuta, s, conDisco, volsImagen)
		if err != nil {
			e := Estado{ID: s.ID, Donde: "error: " + err.Error()}
			var conCodigo *errorConCodigo
			if errors.As(err, &conCodigo) {
				e.Codigo = conCodigo.codigo
			}
			estados = append(estados, e)
			continue
		}
		aqui := strings.Join(donde, ", ")
		if errImagen != nil {
			// Sin saber sus VOLUME, su huella cambiaría y se rehará sin ellos: se deja como esté.
			if existe && c.State == "running" {
				estados = append(estados, Estado{ID: s.ID, Donde: aqui + " · warning: could not inspect its image (" + errImagen.Error() + "); it keeps running as before"})
			} else {
				estados = append(estados, Estado{ID: s.ID, Donde: "error: could not inspect its image (" + errImagen.Error() + ")"})
			}
			continue
		}
		h := huella(cfg)
		cfg["Labels"].(map[string]string)[etiquetaHuella] = h

		enMarcha := existe && c.State == "running"
		if discoAhora && o.Discos != nil && maquina == "" {
			// Aún no se sabe si la máquina puede (un fallo pasajero del auxiliar): la
			// que ya va con disco no se rehace sin él. Se espera.
			if enMarcha {
				estados = append(estados, Estado{ID: s.ID, Donde: aqui + " · warning: waiting to check its disk; it keeps running as before"})
			} else {
				estados = append(estados, Estado{ID: s.ID, Donde: "error: waiting to mount its disk", Codigo: discos.CodigoError})
			}
			continue
		}
		if enMarcha && c.Labels[etiquetaHuella] == h {
			if conDisco && !o.Discos.Listo(nec) {
				// Le han desmontado el disco con la trampa en marcha: se vuelve a montar
				// (el mismo dispositivo, que ella aún tiene) para seguir leyéndola.
				pendientes = append(pendientes, pendiente{i: len(estados), s: s, aqui: aqui, montar: true, nec: nec})
				estados = append(estados, Estado{ID: s.ID})
				continue
			}
			estados = append(estados, Estado{ID: s.ID, Donde: aqui})
			if s.Manifiesto.Red == nil {
				// para las sondas de aislamiento van solo las del puente:
				// las de IP propia comparten segmento por diseño.
				porRed[redDe(o, s)]++
			} else {
				if err := asegurarCaptura(ctx, d, o, p.Sensor, s.ID, c.ID, cfg); err != nil {
					estados[len(estados)-1].Donde += " · warning: capture companion: " + err.Error()
				}
				// La MAC de la trampa, para el vigilante ARP (hallazgo 1):
				// se pide solo mientras no se sepa (tras un reinicio, la
				// trampa reusa contenedor y no vuelve a crearse).
				apuntarMAC(ctx, d, c.ID, s.ID)
			}
			continue
		}
		sigue := func(aviso string) {
			if enMarcha {
				estados = append(estados, Estado{ID: s.ID, Donde: aqui + " · warning: " + aviso + "; it keeps running as before"})
			} else {
				estados = append(estados, Estado{ID: s.ID, Donde: "error: " + aviso})
			}
		}
		// Con la licencia caducada, una trampa de pago desplegada sigue (y se rehace igual si
		// se cae), pero no se despliega ni se cambia ninguna: no podría arrancar.
		if caducada && dePago(s, licenciaRuta) && !(existe && c.Labels[etiquetaHuella] == h) {
			sigue("the Cloud license has expired: paid decoys cannot be deployed or changed until it is renewed")
			continue
		}
		if e := errRed[redDe(o, s)]; e != nil {
			sigue("could not prepare the decoy network (" + e.Error() + ")")
			continue
		}
		// La imagen se descarga aparte: una descarga larga no para al sensor
		// (ni su salud, ni la lectura de eventos) y la trampa sigue con la
		// imagen de antes hasta que la nueva esté entera.
		if img := s.Manifiesto.Contenedor.Imagen; !d.ImagenPresente(ctx, img) {
			sigue(pedirImagen(d, img))
			continue
		}
		// El contenedor de antes se quita antes de montar su disco: lo que tenga
		// en la carpeta de la máquina pasa al disco nuevo con nadie escribiendo.
		if existe {
			// Si lo que se quita es una trampa que se cayó con la misma configuración, su
			// cuenta de reinicios y su falta de memoria se van con el contenedor: se apuntan
			// antes (salud.go, caidas).
			if !enMarcha && c.Labels[etiquetaHuella] == h {
				anotarCaida(ctx, d, s.ID, c)
			}
			_ = borrar(ctx, d, nombreCaptura(p.Sensor, s.ID))
			if err := borrar(ctx, d, c.ID); err != nil {
				sigue("could not remove the previous container (" + err.Error() + ")")
				continue
			}
		}
		if conDisco && !o.Discos.Listo(nec) {
			pendientes = append(pendientes, pendiente{i: len(estados), s: s, cfg: cfg, aqui: aqui, nec: nec})
			estados = append(estados, Estado{ID: s.ID})
			continue
		}
		estados = append(estados, crear(s, cfg, aqui, conDisco, nec))
	}

	// Los discos que faltan y los que sobran, con un solo auxiliar.
	if len(pendientes) > 0 || len(retirarDiscos) > 0 {
		var montar []discos.Montaje
		for _, x := range pendientes {
			montar = append(montar, conViejos(ctx, d, p.Sensor, x.nec))
		}
		res := o.Discos.Asegurar(ctx, p.Sensor, montar, retirarDiscos)
		for _, x := range pendientes {
			e := res[x.s.ID]
			montado := e.Codigo == "" && o.Discos.Listo(x.nec)
			switch {
			case x.i < 0:
				// Parada: su estado no cambia.
			case montado && x.montar:
				estados[x.i] = Estado{ID: x.s.ID, Donde: x.aqui}
				if x.s.Manifiesto.Red == nil {
					porRed[redDe(o, x.s)]++
				}
			case montado:
				estados[x.i] = crear(x.s, x.cfg, x.aqui, true, x.nec)
			case x.montar:
				estados[x.i] = Estado{ID: x.s.ID, Donde: "error: its disk could not be mounted again, so its events cannot be read (" + motivoDisco(e) + ")", Codigo: e.Codigo}
			case o.Discos.Fallo(x.s.ID) != "" || o.Discos.Maquina(ctx, p.Sensor, true) != discos.CodigoFijo:
				// Sin su disco, por la máquina o por el suyo: va como antes, con el
				// vigilante de 10 s, y se dice.
				sinDisco[x.s.ID] = codigoSinDisco(o.Discos.Maquina(ctx, p.Sensor, true), o.Discos.Fallo(x.s.ID))
				cfg, donde, err := config(o, p.Sensor, licenciaRuta, x.s, false, nil)
				if err != nil {
					estados[x.i] = Estado{ID: x.s.ID, Donde: "error: " + err.Error()}
					continue
				}
				cfg["Labels"].(map[string]string)[etiquetaHuella] = huella(cfg)
				estados[x.i] = crear(x.s, cfg, strings.Join(donde, ", "), false, x.nec)
			default:
				// Pasajero: se espera, sin rehacerla sin disco.
				estados[x.i] = Estado{ID: x.s.ID, Donde: "error: waiting to mount its disk (" + motivoDisco(e) + ")", Codigo: discos.CodigoError}
			}
		}
	}

	for _, red := range redesAntiguas {
		if r, err := d.InspeccionarRed(ctx, red); err == nil && len(r.Containers) == 0 {
			_ = d.BorrarRed(ctx, red)
		}
	}
	// El aislamiento no se supone: se prueba. Si el motor no lo aplica (sin
	// iptables, Podman, algunos motores en VM), cada trampa afectada lo dice.
	seVen := comprobarAislamiento(ctx, d, o, p.Sensor, porRed)
	redes := map[string]string{}
	propia := map[string]bool{}
	for _, t := range p.Trampas {
		redes[t.ID] = redDe(o, t)
		propia[t.ID] = t.Manifiesto.Red != nil
	}
	for i, e := range estados {
		if strings.HasPrefix(e.Donde, "error") || strings.HasPrefix(e.Donde, prefijoParada) {
			continue
		}
		if c := sinDisco[e.ID]; c != "" {
			estados[i].Donde += " · " + avisoSinDisco(c)
			estados[i].Avisos = append(estados[i].Avisos, c)
		}
		if aviso := o.DiscoLleno[e.ID]; aviso != "" {
			estados[i].Donde += " · " + aviso
			estados[i].Avisos = append(estados[i].Avisos, CodigoDiscoLleno)
		}
		if propia[e.ID] {
			// Con IP propia no hay puente que aislar: las trampas van en el
			// segmento del cliente y se ven entre sí como dos equipos
			// cualesquiera de esa red. Es lo que hay y se dice.
			texto, codigos := avisosIPPropia(e.ID)
			estados[i].Donde += " · " + texto
			estados[i].Avisos = append(estados[i].Avisos, codigos...)
			continue
		}
		if seVen[redes[e.ID]] {
			estados[i].Donde += " · " + avisoAislamiento
		} else if !garantizada[redes[e.ID]] {
			estados[i].Donde += " · " + avisoSinGarantia
		}
	}
	return estados, errors.Join(fallos...)
}

// pendiente: una trampa que espera a que el auxiliar monte su disco. i es su sitio
// en los estados (-1: parada, su estado no cambia); montar, que solo hay que montar
// (su contenedor sigue en marcha o está parada), sin crear nada.
type pendiente struct {
	i      int
	s      plan.TrampaPlan
	cfg    map[string]any
	aqui   string
	montar bool
	nec    discos.Montaje // lo que tiene que tener su disco
}

// necesidad: lo que tiene que tener el disco de una trampa para su contenedor: una
// carpeta por escribible y otra por cada VOLUME de su imagen que no monta.
func necesidad(s plan.TrampaPlan, licenciaRuta string, volumenesImagen []string) discos.Montaje {
	m := discos.Montaje{ID: s.ID, Carpetas: carpetasImagen(s, licenciaRuta, volumenesImagen)}
	if s.Manifiesto.Contenedor != nil {
		m.Escribibles = len(s.Manifiesto.Contenedor.Escribibles)
	}
	return m
}

// conViejos añade a lo que necesita el auxiliar los volúmenes de antes del disco
// (los de sus escribibles), cuyo contenido pasa al disco si es nuevo: las claves
// SSH de Cowrie no cambian.
func conViejos(ctx context.Context, d *docker.Cliente, sensor string, m discos.Montaje) discos.Montaje {
	if m.Escribibles == 0 {
		return m
	}
	ctx, cancelar := context.WithTimeout(ctx, 30*time.Second)
	defer cancelar()
	vs, err := d.Volumenes(ctx, map[string][]string{"label": {etiquetaSensor + "=" + sensor, etiquetaTrampa + "=" + m.ID}})
	if err != nil {
		return m
	}
	for _, v := range vs {
		for i := 0; i < m.Escribibles; i++ {
			if v.Name == fmt.Sprintf("sd-%s-%s-%d", sensor, m.ID, i) {
				if m.Volumenes == nil {
					m.Volumenes = map[int]string{}
				}
				m.Viejos = append(m.Viejos, i)
				m.Volumenes[i] = v.Name
			}
		}
	}
	sort.Ints(m.Viejos)
	return m
}

// codigoSinDisco: por qué una trampa va sin disco. Sin saber aún si la máquina
// puede (un fallo pasajero), nada que decir.
func codigoSinDisco(maquina, fallo string) string {
	switch {
	case maquina == "":
		return ""
	case maquina != discos.CodigoFijo:
		return maquina
	}
	return fallo
}

func motivoDisco(e discos.Estado) string {
	if e.Detalle != "" {
		return e.Codigo + ": " + e.Detalle
	}
	return e.Codigo
}

// avisoSinDisco: lo que dice el estado de una trampa sin disco propio. La consola
// guarda 200 caracteres de él; el hecho disco.trampas lo explica entero.
func avisoSinDisco(codigo string) string {
	return "warning: no fixed-size disk (" + codigo + "); its folders are checked every 10 s"
}

const avisoSinGarantia = "warning: the container engine does not confirm that this decoy cannot reach the Internet or see the other decoys"

// avisoSegmento: lo que cambia el modo «IP propia» (docs/diseno/red.md §2):
// sin puente aislado que las separe, las trampas con IP propia son equipos
// más del segmento del cliente. Los atacantes de una trampa pueden ver a
// las demás, como pueden ver cualquier equipo real de esa red.
const avisoSegmento = "warning: with its own IP the decoy sits on the customer segment, not isolated from the other decoys or the devices on that network"

// prefijoParada encabeza el estado de una trampa que el sensor ha parado.
const prefijoParada = "parada: "

// Parar para los contenedores de una trampa de este sensor y no vuelve hasta
// que lo están. Sin contenedor, o ya parado, no es un error: así se puede
// llamar las veces que haga falta para confirmar que no corre.
func Parar(ctx context.Context, d *docker.Cliente, sensor, id string) error {
	existentes, err := d.ListarConEtiqueta(ctx, etiquetaSensor+"="+sensor)
	if err != nil {
		return err
	}
	var fallos []error
	for _, c := range existentes {
		de := c.Labels[etiquetaTrampa]
		if de == "" {
			de = c.Labels[etiquetaAntigua]
		}
		if de != id || c.State == "exited" || c.State == "created" || c.State == "dead" {
			continue
		}
		if err := parar(ctx, d, c.ID); err != nil {
			fallos = append(fallos, err)
		}
	}
	return errors.Join(fallos...)
}

// parar para un contenedor sin dejarse cortar a medias; si ya no estaba, no
// es un error.
func parar(ctx context.Context, d *docker.Cliente, id string) error {
	ctx, cancelar := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelar()
	if err := d.Parar(ctx, id); err != nil && !docker.NoExiste(err) {
		return err
	}
	return nil
}

// EnlaceAcompanante es el enchufe Unix abstracto (en el espacio de red de la
// trampa) por el que el acompañante de captura le pasa las tramas.
const EnlaceAcompanante = "@sugardaddy-enlace"

// etiquetaCaptura marca el acompañante de captura de una trampa (sin
// etiquetaSensor: Aplicar no lo confunde con una trampa).
const etiquetaCaptura = "sugardaddy.captura"

// nombreCaptura: con «_», que no cabe en el id de un sensor ni de una trampa.
func nombreCaptura(sensor, id string) string { return "sd_captura_" + sensor + "_" + id }

// asegurarCaptura deja en marcha el acompañante de captura de una trampa que
// captura, unido a su espacio de red (docs/diseno/aislamiento-trampas.md §3): la
// imagen del propio sensor con su orden «captura», NET_RAW y nada más. Si la
// trampa se ha rehecho, el acompañante se rehace con ella (su red es la del
// contenedor de entonces).
func asegurarCaptura(ctx context.Context, d *docker.Cliente, o Opciones, sensor, id, contenedor string, cfg map[string]any) error {
	bpf, oscuras := "", ""
	for _, e := range lista(cfg["Env"]) {
		if v, ok := strings.CutPrefix(e, "SD_RED_BPF="); ok {
			bpf = v
		}
		// La darknet contesta por sus IP oscuras: el acompañante deja salir solo esas y las
		// de la interfaz (C18).
		if v, ok := strings.CutPrefix(e, "SD_DARKNET_RANGOS="); ok {
			oscuras = v
		}
	}
	if bpf == "" {
		return nil
	}
	if o.ImagenSonda == "" {
		return errors.New("the sensor image is not known (SENSOR_IMAGEN), so the decoy cannot capture")
	}
	nombre := nombreCaptura(sensor, id)
	quiero := configCaptura(o.ImagenSonda, id, contenedor, bpf, oscuras)
	if i, err := d.Inspeccionar(ctx, nombre); err == nil {
		st, _ := i["State"].(map[string]any)
		hc, _ := i["HostConfig"].(map[string]any)
		c, _ := i["Config"].(map[string]any)
		// Con la orden de ahora: uno de antes (sin las redes oscuras) se rehace.
		if st["Running"] == true && hc["NetworkMode"] == "container:"+contenedor &&
			slices.Equal(lista(c["Cmd"]), lista(quiero["Cmd"])) {
			return nil
		}
	}
	if err := borrar(ctx, d, nombre); err != nil {
		return err
	}
	cid, err := d.Crear(ctx, nombre, quiero)
	if err != nil {
		return err
	}
	return d.Arrancar(ctx, cid)
}

// configCaptura es el acompañante de captura de una trampa: la imagen del sensor
// con su orden «captura», unido al espacio de red de la trampa, NET_RAW y nada más.
func configCaptura(imagen, id, contenedor, bpf, oscuras string) map[string]any {
	orden := []string{"captura", bpf}
	if oscuras != "" {
		orden = append(orden, oscuras)
	}
	return map[string]any{
		"Image":  imagen,
		"Cmd":    orden,
		"User":   "0:0",
		"Labels": map[string]string{etiquetaCaptura: id},
		"HostConfig": map[string]any{
			"NetworkMode":    "container:" + contenedor,
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			// Solo para el enchufe crudo. Un proceso root sin más capacidades: no
			// cambia rutas, ni ficheros ajenos, ni sale de su contenedor.
			"CapAdd":        []string{"NET_RAW"},
			"SecurityOpt":   []string{"no-new-privileges"},
			"Memory":        docker.MemoriaAcompanante,
			"MemorySwap":    docker.MemoriaAcompanante,
			"NanoCpus":      docker.CPUAcompanante,
			"CpuShares":     docker.PesoCPUTrampa,
			"PidsLimit":     16,
			"RestartPolicy": map[string]string{"Name": "unless-stopped"},
			"LogConfig":     docker.RegistrosAcotados(),
		},
	}
}

// codigoMotor: el código estable de un rechazo de sd-motor («… [motor.rechazo]»), si lo es.
func codigoMotor(err error) string {
	var ea *docker.ErrAPI
	if errors.As(err, &ea) && ea.Codigo == 403 && strings.HasPrefix(ea.Mensaje, "sd-motor:") {
		if i := strings.LastIndex(ea.Mensaje, "["); i >= 0 && strings.HasSuffix(ea.Mensaje, "]") {
			return ea.Mensaje[i+1 : len(ea.Mensaje)-1]
		}
		return "motor.rechazo"
	}
	return ""
}

func lista(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var r []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				r = append(r, s)
			}
		}
		return r
	}
	return nil
}

// borrar quita un contenedor sin dejarse cortar a medias (el sensor puede
// estar parándose); si ya no estaba, no es un error.
func borrar(ctx context.Context, d *docker.Cliente, id string) error {
	ctx, cancelar := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelar()
	if err := d.Borrar(ctx, id); err != nil && !docker.NoExiste(err) {
		return err
	}
	return nil
}

// apuntarMAC le pregunta al motor por la MAC del contenedor de una trampa con
// IP propia y la deja apuntada (hallazgo 1): el vigilante ARP la usa para no
// dar por reclamo de otro equipo un ARP cuya MAC fuente es de una trampa de
// este sensor. Pregunta SIEMPRE y actualiza si cambió (hallazgo N4 de la
// re-revisión): un contenedor recreado trae MAC nueva y la defensa de
// profundidad quedaría con la vieja; la primera línea, descartar el ARP
// saliente (PACKET_OUTGOING), no se afecta. Si el motor no la dice, no pasa
// nada: la MAC es la defensa de profundidad, no la única.
func apuntarMAC(ctx context.Context, d *docker.Cliente, contenedor, idTrampa string) {
	if idTrampa == "" || contenedor == "" {
		return
	}
	ctx, cancelar := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelar()
	insp, err := d.Inspeccionar(ctx, contenedor)
	if err != nil {
		return
	}
	ns, _ := insp["NetworkSettings"].(map[string]any)
	if ns == nil {
		return
	}
	// La del punto de red propio (macvlan en producción, puente de banco en el
	// banco), y si no, la general: una trampa va en una sola red.
	if redes, es := ns["Networks"].(map[string]any); es {
		for _, r := range redes {
			if punto, es := r.(map[string]any); es {
				if mac, _ := punto["MacAddress"].(string); mac != "" {
					ApuntarMAC(idTrampa, mac)
					return
				}
			}
		}
	}
	if mac, _ := ns["MacAddress"].(string); mac != "" {
		ApuntarMAC(idTrampa, mac)
	}
}

// borrarVolumenesRetirados quita los volúmenes de las trampas de este sensor
// que ya no están en el plan ni tienen contenedor: por su etiqueta (desde la
// 0.12.1) o, los de antes, por su nombre exacto. Y los de una trampa que sigue y
// ya no los usa: los de antes del disco cuando su contenedor ya va con él (su
// contenido ya pasó al disco), o los del disco cuando va sin él.
func borrarVolumenesRetirados(ctx context.Context, d *docker.Cliente, sensor string, quedan map[string]bool, porID map[string]docker.Contenedor) error {
	ctx, cancelar := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelar()
	var fallos []error
	etiquetados, err := d.Volumenes(ctx, map[string][]string{"label": {etiquetaSensor + "=" + sensor}})
	if err != nil {
		return err
	}
	for _, v := range etiquetados {
		id := v.Labels[etiquetaTrampa]
		if id == "" {
			continue
		}
		sobra := !quedan[id]
		if c, existe := porID[id]; quedan[id] && existe {
			sobra = (c.Labels[etiquetaDisco] == "1") != strings.HasPrefix(v.Name, prefijoVolumenDisco)
		}
		if sobra {
			if err := d.BorrarVolumen(ctx, v.Name); err != nil {
				fallos = append(fallos, err)
			}
		}
	}
	// Los de antes de la 0.12.1, sin etiquetas: solo los de las trampas que se
	// acaban de retirar, por su nombre exacto.
	for id := range porID {
		if quedan[id] {
			continue
		}
		prefijo := "sd-" + sensor + "-" + id + "-"
		patron := regexp.MustCompile(`^` + regexp.QuoteMeta(prefijo) + `\d+$`)
		viejos, err := d.Volumenes(ctx, map[string][]string{"name": {prefijo}})
		if err != nil {
			fallos = append(fallos, err)
			continue
		}
		for _, v := range viejos {
			if len(v.Labels) == 0 && patron.MatchString(v.Name) {
				if err := d.BorrarVolumen(ctx, v.Name); err != nil {
					fallos = append(fallos, err)
				}
			}
		}
	}
	return errors.Join(fallos...)
}

// RedDeTrampa es por dónde contesta una trampa en marcha: sus direcciones en las redes
// del motor y los puertos TCP de dentro que publica. Lo dice el motor, no la trampa.
type RedDeTrampa struct {
	IPs     map[netip.Addr]bool
	Puertos map[uint16]bool
}

// RedesDeTrampas da, por id, la RedDeTrampa de cada trampa en marcha de este sensor
// (ZS-7: con qué se casa una conexión que ha visto la máquina).
func RedesDeTrampas(ctx context.Context, d *docker.Cliente, sensor string) (map[string]RedDeTrampa, error) {
	cs, err := d.ListarConEtiqueta(ctx, etiquetaSensor+"="+sensor)
	if err != nil {
		return nil, err
	}
	r := map[string]RedDeTrampa{}
	for _, c := range cs {
		id := c.Labels[etiquetaTrampa]
		if id == "" {
			id = c.Labels[etiquetaAntigua]
		}
		if id == "" || c.State != "running" {
			continue
		}
		t := RedDeTrampa{IPs: map[netip.Addr]bool{}, Puertos: map[uint16]bool{}}
		for _, p := range c.NetworkSettings.Networks {
			for _, ip := range []string{p.IPAddress, p.GlobalIPv6Address} {
				if a, err := netip.ParseAddr(ip); err == nil {
					t.IPs[a.Unmap()] = true
				}
			}
		}
		for _, p := range c.Ports {
			if p.Type == "tcp" && p.PublicPort > 0 && p.PrivatePort > 0 && p.PrivatePort <= 65535 {
				t.Puertos[uint16(p.PrivatePort)] = true
			}
		}
		r[id] = t
	}
	return r, nil
}

// ContenedorDeTrampa da el id del contenedor EN MARCHA de una trampa de este
// sensor, para sacarle un fichero que capturó (captura de artefactos). "" si no
// hay (la trampa no está, o está parada): el que llama lo reintenta. Solo mira
// contenedores de este sensor por su etiqueta, nunca de otro de la máquina.
func ContenedorDeTrampa(ctx context.Context, d *docker.Cliente, sensor, trampa string) (string, error) {
	cs, err := d.ListarConEtiqueta(ctx, etiquetaSensor+"="+sensor)
	if err != nil {
		return "", err
	}
	for _, c := range cs {
		id := c.Labels[etiquetaTrampa]
		if id == "" {
			id = c.Labels[etiquetaAntigua]
		}
		if id == trampa && c.State == "running" {
			return c.ID, nil
		}
	}
	return "", nil
}

// redDe: la red del puente donde va la trampa, o la macvlan propia si pide
// el modo «IP propia» (docs/diseno/red.md §4).
func redDe(o Opciones, s plan.TrampaPlan) string {
	if s.Manifiesto.Red != nil {
		return redPropiaDe(o)
	}
	if s.Manifiesto.Aislamiento != nil && s.Manifiesto.Aislamiento.Salida {
		return redConSalida
	}
	return redTrampas
}

// Descargas de imágenes en curso o fallidas, por imagen. Las lanza Aplicar y
// corren aparte; una fallida se reintenta pasado un rato.
var descargas = struct {
	sync.Mutex
	en map[string]*descarga
	wg sync.WaitGroup
}{en: map[string]*descarga{}}

type descarga struct {
	enCurso bool
	err     error
	fin     time.Time
}

const reintentoDescarga = 5 * time.Minute

// pedirImagen lanza (si no está ya) la descarga de una imagen y dice cómo va.
func pedirImagen(d *docker.Cliente, img string) string {
	if !docker.ReferenciaValida(img) {
		return "error: not a valid image reference"
	}
	descargas.Lock()
	defer descargas.Unlock()
	x := descargas.en[img]
	if x != nil && x.enCurso {
		return "downloading the new image"
	}
	if x != nil && x.err != nil && time.Since(x.fin) < reintentoDescarga {
		return "could not download the new image (" + x.err.Error() + "); will retry"
	}
	descargas.en[img] = &descarga{enCurso: true}
	descargas.wg.Add(1)
	go func() {
		defer descargas.wg.Done()
		ctx, cancelar := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancelar()
		err := d.Descargar(ctx, img)
		descargas.Lock()
		descargas.en[img] = &descarga{err: err, fin: time.Now()}
		descargas.Unlock()
	}()
	return "downloading the new image"
}

const avisoAislamiento = "warning: the decoys on this machine can see each other (the Docker engine does not enforce isolation between containers)"

// Último resultado de la sonda por red. Es una propiedad del motor, no de
// las trampas: se vuelve a probar cada hora.
var sondas = map[string]struct {
	seVen  bool
	cuando time.Time
}{}

const cadaSonda = time.Hour

// comprobarAislamiento prueba, en cada red con dos trampas o más de este
// sensor, si dos contenedores de esa red se ven. Lo hacen dos contenedores
// efímeros con la imagen del sensor (uno escucha y otro llama), tan
// endurecidos como una trampa: no se toca ninguna trampa, que lo apuntaría
// como un ataque. Devuelve las redes donde se ven.
func comprobarAislamiento(ctx context.Context, d *docker.Cliente, o Opciones, sensor string, porRed map[string]int) map[string]bool {
	if o.ImagenSonda == "" {
		return nil
	}
	seVen := map[string]bool{}
	for red, n := range porRed {
		if n < 2 {
			continue
		}
		if s, ok := sondas[red]; ok && time.Since(s.cuando) < cadaSonda {
			seVen[red] = s.seVen
			continue
		}
		llega, err := sondear(ctx, d, o.ImagenSonda, sensor, red)
		if err != nil {
			continue // sin resultado no se avisa ni se guarda: se reintenta la próxima vez
		}
		sondas[red] = struct {
			seVen  bool
			cuando time.Time
		}{llega, time.Now()}
		seVen[red] = llega
	}
	return seVen
}

const etiquetaSonda = "sugardaddy.sonda"

func sondear(ctx context.Context, d *docker.Cliente, imagen, sensor, red string) (bool, error) {
	ctx, cancelar := context.WithTimeout(ctx, time.Minute)
	defer cancelar()
	// Las que quedaran de otra vuelta, por su etiqueta, nunca por nombre.
	if viejas, err := d.ListarConEtiqueta(ctx, etiquetaSonda+"="+sensor); err == nil {
		for _, c := range viejas {
			_ = d.Borrar(ctx, c.ID)
		}
	}
	crear := func(papel string, cmd ...string) (string, error) {
		// Con «_», que no cabe en el id de un sensor ni de una trampa: nunca
		// coincide con el nombre de un contenedor de trampa.
		id, err := d.Crear(ctx, "sd_sonda_"+sensor+"_"+papel, map[string]any{
			"Image":  imagen,
			"Cmd":    cmd,
			"Labels": map[string]string{etiquetaSonda: sensor},
			"HostConfig": map[string]any{
				"NetworkMode":    red,
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges"},
				"Memory":         docker.MemoriaAcompanante,
				"MemorySwap":     docker.MemoriaAcompanante,
				"NanoCpus":       docker.CPUAcompanante,
				"CpuShares":      docker.PesoCPUTrampa,
				"PidsLimit":      16,
				"LogConfig":      docker.RegistrosAcotados(),
			},
		})
		if err != nil {
			return "", err
		}
		return id, d.Arrancar(ctx, id)
	}
	limpiar := func(id string) { _ = d.Borrar(context.WithoutCancel(ctx), id) }

	escucha, err := crear("escucha", "escuchar", ":"+puertoSonda)
	if escucha != "" {
		defer limpiar(escucha)
	}
	if err != nil {
		return false, err
	}
	i, err := d.Inspeccionar(ctx, escucha)
	if err != nil {
		return false, err
	}
	ns, _ := i["NetworkSettings"].(map[string]any)
	redes, _ := ns["Networks"].(map[string]any)
	r, _ := redes[red].(map[string]any)
	ip, _ := r["IPAddress"].(string)
	if ip == "" {
		return false, fmt.Errorf("the probe has no address on %s", red)
	}
	llama, err := crear("llama", "sondear", net.JoinHostPort(ip, puertoSonda))
	if llama != "" {
		defer limpiar(llama)
	}
	if err != nil {
		return false, err
	}
	codigo, err := d.Esperar(ctx, llama)
	if err != nil {
		return false, err
	}
	if codigo != 0 {
		// Sin llegar, vale solo si la mitad que escucha seguía en pie: si se cayó, no hay
		// resultado (se reintenta), no «están aisladas».
		i, err := d.Inspeccionar(ctx, escucha)
		if err != nil {
			return false, err
		}
		if st, ok := i["State"].(map[string]any); ok && st["Running"] == false {
			return false, errors.New("the probe listener stopped before the call")
		}
	}
	return codigo == 0, nil
}

// Puerto de la sonda: alto, porque la sonda no tiene capacidades.
const puertoSonda = "7777"

// La carpeta de registros es lo único del anfitrión que ve el contenedor. El
// honeypot corre con su propio usuario, así que tiene que poder escribir en ella.
//
// Solo la de una trampa sin disco: dentro de discos/<id>/ no crea nunca nada el
// sensor. Si creara la carpeta de registros con el disco desmontado, Docker podría
// arrancar la trampa sobre el disco de la máquina.
//
// Con sd-motor, «registros» es de root y la carpeta de una trampa nueva la crea él al
// crear su contenedor (intermediario/camino.go, V31): aquí no se puede, y no pasa nada.
// Sin sd-motor (un banco que habla directamente con Docker), la crea el sensor.
func prepararRegistros(o Opciones, id string) error {
	dir := registrosAnfitrion(o, id)
	if fi, err := os.Lstat(dir); err == nil {
		// Una de antes (1777, del sensor) gana el setgid; cualquier otra no se toca.
		if fi.IsDir() && fi.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid) == 0o777|os.ModeSticky && esMio(fi) {
			return os.Chmod(dir, modoRegistros)
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return err
	}
	return os.Chmod(dir, modoRegistros)
}

// modoRegistros: con el bit pegajoso, nadie más que su dueño puede apartar o cambiar
// los ficheros del honeypot (por ejemplo, poner un FIFO en su lugar). Con setgid, lo que
// crea el honeypot es del grupo de la carpeta (el del sensor): lo crea en 0640 y el
// sensor lo lee por el grupo, sin que lo lea nadie más.
const modoRegistros = 0o777 | os.ModeSticky | os.ModeSetgid

// reMigas: «modulo,direccion,puerto», hasta 12, separadas por «;». La dirección
// se comprueba aparte como IP.
var reMigas = regexp.MustCompile(`^[a-z0-9-]{1,40},[0-9A-Fa-f.:]{2,45},[0-9]{1,5}$`)

// esMigas: lo que manda la consola en Migas tiene la forma cerrada de siempre;
// lo que no, no llega al entorno de la trampa.
func esMigas(v string) bool {
	if v == "" || len(v) > 12*96 {
		return false
	}
	partes := strings.Split(v, ";")
	if len(partes) > 12 {
		return false
	}
	for _, p := range partes {
		if !reMigas.MatchString(p) {
			return false
		}
		c := strings.Split(p, ",")
		n, err := strconv.Atoi(c[2])
		if net.ParseIP(c[1]) == nil || err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// La forma cerrada de ${sd.mundo} (la misma que comprueba la consola en
// lib/server/mundo.ts): dominio, empresa, de 1 a 6 personas y hasta 12 equipos,
// cada equipo con el acceso que su trampa acepta y el acceso a la propia
// (a=usuario/clave), todo ASCII y sin nada que pueda partir el entorno.
var (
	reMundoDominio = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
	reMundoEmpresa = regexp.MustCompile(`^[A-Za-z0-9 -]{0,63}$`)
	reMundoPersona = regexp.MustCompile(`^[a-z0-9.]{1,32}/[A-Za-z ]{1,63}$`)
	reMundoEquipo  = regexp.MustCompile(`^[a-z]{1,12}/[A-Za-z0-9-]{1,63}/[0-9A-Fa-f.:]{2,45}/[0-9]{1,5}/[A-Za-z0-9._-]{1,32}/[A-Za-z0-9!#*@._-]{1,40}$`)
	reMundoAcceso  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}/[A-Za-z0-9!#*@._-]{1,40}$`)
)

// esMundo: lo que manda la consola en Mundo tiene la forma cerrada; lo que no,
// no llega a la trampa.
func esMundo(v string) bool {
	if v == "" || len(v) > 2048 {
		return false
	}
	partes := strings.Split(v, ";")
	if len(partes) != 5 {
		return false
	}
	for i, pref := range []string{"d=", "e=", "p=", "h=", "a="} {
		if !strings.HasPrefix(partes[i], pref) {
			return false
		}
		partes[i] = partes[i][2:]
	}
	if !reMundoDominio.MatchString(partes[0]) || !reMundoEmpresa.MatchString(partes[1]) || !reMundoAcceso.MatchString(partes[4]) {
		return false
	}
	personas := strings.Split(partes[2], ",")
	if partes[2] == "" || len(personas) > 6 {
		return false
	}
	for _, p := range personas {
		if !reMundoPersona.MatchString(p) {
			return false
		}
	}
	if partes[3] == "" {
		return true
	}
	equipos := strings.Split(partes[3], ",")
	if len(equipos) > 12 {
		return false
	}
	for _, e := range equipos {
		if !reMundoEquipo.MatchString(e) {
			return false
		}
		c := strings.Split(e, "/")
		n, err := strconv.Atoi(c[3])
		if net.ParseIP(c[2]) == nil || err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// esHex64: una clave de marca bien formada (32 bytes en hex en minúscula).
// maxAccesos: las claves que lleva ${sd.accesos} como mucho.
const maxAccesos = 32

// esAccesos: la forma cerrada de ${sd.accesos}, de 1 a maxAccesos claves de 64
// hex separadas por comas.
func esAccesos(v string) bool {
	if v == "" || len(v) > maxAccesos*65 {
		return false
	}
	partes := strings.Split(v, ",")
	if len(partes) > maxAccesos {
		return false
	}
	for _, p := range partes {
		if !esHex64(p) {
			return false
		}
	}
	return true
}

func esHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ipsAnfitrion rellena ${sd.ipsAnfitrion} (contrato: HUECOS_DEL_SENSOR): las IP
// de la máquina por las que llega el atacante, separadas por comas, para lo que
// una trampa anuncia en el descubrimiento (SSDP, WS-Discovery). Dentro del
// contenedor la trampa solo ve la IP interna de Docker, que la delataría. La de
// escucha si el sensor publica en una; si publica en todas, las de sus
// interfaces de red; vacío si aún no las sabe (la trampa usa la suya).
func ipsAnfitrion(o Opciones) string {
	if o.Escucha != "" && o.Escucha != "0.0.0.0" {
		return o.Escucha
	}
	return strings.Join(o.Direcciones, ",")
}

func encendido(v any) bool {
	return v == true || v == "yes" || v == "true"
}

// puerto resuelve el puerto del anfitrión: uno fijo del manifiesto lleva el
// desplazamiento del nodo; uno que viene de un parámetro se usa tal cual,
// porque es el que ha elegido quien despliega.
func puerto(expuesto any, rellenar func(string) string, desplazar int) (int, error) {
	switch e := expuesto.(type) {
	case float64:
		n := int(e) + desplazar
		if e != e || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port: %v", expuesto)
		}
		return n, nil
	case string:
		n, err := strconv.Atoi(rellenar(e))
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port: %q", rellenar(e))
		}
		return n, nil
	}
	return 0, fmt.Errorf("invalid port: %v", expuesto)
}

// DestinoDeToque: a qué dirección y puerto se hace el toque que pide la consola
// para la trampa s (C62: una consola tomada no usa el sensor para tocar otra cosa).
// El puerto tiene que ser uno de los TCP que publica la trampa con sus parámetros;
// la dirección, una de la propia máquina en la que se publica: la de su Escucha, o
// la del sensor, o, en 0.0.0.0, una de sus direcciones medidas o de sus interfaces
// (la consola manda la de Destinos o la que el sensor le contó). Un nombre vale si
// resuelve a una de ellas, y se toca esa IP, no el nombre. Una trampa con IP propia
// no publica en la máquina: se toca su IP, con el puerto del contenedor, diga lo
// que diga la orden. false: no es de la trampa y no se toca.
func DestinoDeToque(ctx context.Context, o Opciones, s plan.TrampaPlan, direccion string, puertoPedido int) (string, int, bool) {
	c := s.Manifiesto.Contenedor
	if c == nil {
		return "", 0, false
	}
	rellenar := func(t string) string {
		return hueco.ReplaceAllStringFunc(t, func(h string) string { return textoDeParametro(s.Parametros[h[2:len(h)-1]]) })
	}
	propia := ""
	if s.Manifiesto.Red != nil {
		if propia = ipPropiaDe(o, s.ID); propia == "" {
			return "", 0, false
		}
	}
	puertoDe := 0
	for _, p := range c.Puertos {
		if p.Protocolo != "tcp" || (p.Si != "" && !encendido(s.Parametros[p.Si])) {
			continue
		}
		n, err := puerto(p.Expuesto, rellenar, o.Desplazar)
		if propia != "" && (n == puertoPedido || p.Interno == puertoPedido) {
			// La consola no sabe que no publica: manda el expuesto.
			puertoDe = p.Interno
			break
		}
		if propia == "" && err == nil && n == puertoPedido {
			puertoDe = n
			break
		}
	}
	if puertoDe == 0 {
		return "", 0, false
	}
	if propia != "" {
		return propia, puertoDe, true
	}
	validas := map[netip.Addr]bool{}
	switch {
	case s.Escucha != "":
		validas[direccionDe(s.Escucha)] = true
	case o.Escucha != "" && o.Escucha != "0.0.0.0":
		validas[direccionDe(o.Escucha)] = true
	default:
		for _, d := range o.Direcciones {
			validas[direccionDe(d)] = true
		}
		if dd, err := net.InterfaceAddrs(); err == nil {
			for _, d := range dd {
				if n, ok := d.(*net.IPNet); ok {
					if a, ok := netip.AddrFromSlice(n.IP); ok {
						validas[a.Unmap()] = true
					}
				}
			}
		}
	}
	candidatas := []netip.Addr{direccionDe(direccion)}
	if !candidatas[0].IsValid() {
		var err error
		if candidatas, err = net.DefaultResolver.LookupNetIP(ctx, "ip", direccion); err != nil {
			return "", 0, false
		}
		// Los puertos se publican en IPv4 (0.0.0.0 o una de la máquina): antes esas.
		slices.SortStableFunc(candidatas, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
	}
	for _, a := range candidatas {
		if a = a.Unmap(); a.IsValid() && validas[a] {
			return a.String(), puertoDe, true
		}
	}
	return "", 0, false
}

func direccionDe(ip string) netip.Addr {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

// SensorValido: el nombre del sensor que trae el plan, con la forma de un id.
func SensorValido(s string) bool { return idValido.MatchString(s) && !strings.Contains(s, "..") }

func recortarTexto(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// escribirFichero escribe en el sitio (sin cambiar el inodo, que la trampa tiene
// montado) un fichero de la carpeta del sensor que se monta en una trampa: su
// configuración o la licencia. Sin seguir enlaces, ni en el fichero ni en su
// carpeta: una carpeta o un fichero cambiados por un enlace no hacen escribir fuera.
func escribirFichero(ruta, texto string) error {
	dir := filepath.Dir(ruta)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("%s is not a plain folder", dir)
	}
	// Sin O_TRUNC al abrir: primero, que sea un fichero normal (O_NONBLOCK, para que
	// una tubería en su lugar no deje al sensor esperando).
	f, err := os.OpenFile(ruta, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", ruta)
	}
	if err == nil {
		err = f.Truncate(0)
	}
	if err == nil {
		_, err = f.WriteString(texto)
	}
	if err == nil && esMio(fi) {
		// El honeypot corre con su propio usuario: tiene que poder leerlo. Uno que ya
		// adoptó sd-motor es de root (0664, con el grupo del sensor) y se queda así.
		err = f.Chmod(0o644)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// esMio: el fichero es del usuario que corre el sensor.
func esMio(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == os.Geteuid()
}

// PuertosPropios da los puertos que publican en el anfitrión las trampas de
// este sensor («tcp/2222»…): la sonda de puertos los ve ocupados, pero son
// suyos.
func PuertosPropios(ctx context.Context, d *docker.Cliente, sensor string) (map[string]bool, error) {
	existentes, err := d.ListarConEtiqueta(ctx, etiquetaSensor+"="+sensor)
	if err != nil {
		return nil, err
	}
	r := map[string]bool{}
	for _, c := range existentes {
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				r[fmt.Sprintf("%s/%d", p.Type, p.PublicPort)] = true
			}
		}
	}
	return r, nil
}

// textoDeParametro: el valor de un parámetro tal como va en el entorno o en un
// fichero de la trampa. Los números del JSON llegan como float64 y fmt.Sprint
// pondría 1e+06; lo que falta (nil) sería «<nil>» (auditoría 2026-11-14, §5 h16).
func textoDeParametro(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

// PrimerPuertoTCP: el puerto del anfitrión del primer puerto TCP que publica la
// trampa con sus parámetros, el que toca «Prueba mi detección» (en la consola,
// puertoTcp de pruebas.ts). false si no publica ninguno (solo UDP, o «IP propia»,
// que no publica puertos).
func PrimerPuertoTCP(s plan.TrampaPlan, desplazar int) (int, bool) {
	c := s.Manifiesto.Contenedor
	if c == nil || s.Manifiesto.Red != nil {
		return 0, false
	}
	rellenar := func(t string) string {
		return hueco.ReplaceAllStringFunc(t, func(h string) string { return textoDeParametro(s.Parametros[h[2:len(h)-1]]) })
	}
	for _, p := range c.Puertos {
		if p.Protocolo != "tcp" || (p.Si != "" && !encendido(s.Parametros[p.Si])) {
			continue
		}
		if n, err := puerto(p.Expuesto, rellenar, desplazar); err == nil {
			return n, true
		}
	}
	return 0, false
}
