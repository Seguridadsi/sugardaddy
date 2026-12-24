// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Aplicar la configuración firmada de una versión: el trabajo del auxiliar.
//
// El auxiliar es un contenedor de un solo uso, con la imagen del actualizador
// (que lleva docker-compose), lanzado por el actualizador o, la primera vez,
// por el sensor. Monta el socket y la carpeta del nodo en la MISMA ruta que en
// el anfitrión, para que las rutas del compose signifiquen lo mismo dentro y
// fuera. Hace lo que antes solo hacía una reinstalación: escribir compose.yml
// (y el Caddyfile), añadir a .env las variables que falten y levantar todo
// con compose, esperando a que cada servicio esté sano. Si algo falla, deja
// los ficheros como estaban y vuelve a levantar lo anterior.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/canodo"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// Modos: el nodo completo (consola, sensor, actualizador…) o un sensor remoto.
const (
	ModoNodo         = "nodo"
	ModoSensorRemoto = "sensorRemoto"
)

// Aplicacion es un trabajo del auxiliar sobre la carpeta de un nodo o de un sensor remoto.
type Aplicacion struct {
	Dir      string // carpeta en el anfitrión (y, montada, la misma dentro)
	Modo     string // ModoNodo o ModoSensorRemoto
	Proyecto string // proyecto de compose: sugardaddy o sugardaddy-sensor
	Compose  string // ruta del binario de docker-compose
	Docker   *docker.Cliente
	Log      func(msg string, args ...any)
	// Para las pruebas: en producción, time.Now y un segundo.
	Ahora func() time.Time
	Pausa time.Duration // unidad de las esperas (cero: un segundo)
	// Cuánto esperar al cerrojo de compose (cero: EsperaCerrojoCompose).
	EsperaCerrojo time.Duration

	// Lo que no salió al poner el aislamiento de las trampas en la máquina: no
	// para la versión, pero va en su resultado.
	avisoAislamiento string
}

// Resultado es lo que se informa a la consola y queda en .aplicacion.json.
type Resultado struct {
	Version   string `json:"version"`
	Estado    string `json:"estado"` // aplicada o fallida
	Detalle   string `json:"detalle"`
	Cuando    string `json:"cuando"`
	Informado bool   `json:"informado"`
	// Solo mientras se aplica (estado «aplicando»): la copia a la que volver.
	Copia string `json:"copia,omitempty"`
}

// Ficheros que se copian antes de tocar nada y se restauran si algo falla.
var respaldados = []string{"compose.yml", "Caddyfile", ".env", "versiones.env", "ca-consola.crt", FicheroFirmada}

const copiasQueSeGuardan = 3

func (a *Aplicacion) ruta(nombre string) string { return filepath.Join(a.Dir, nombre) }

func (a *Aplicacion) ahora() time.Time {
	if a.Ahora != nil {
		return a.Ahora()
	}
	return time.Now()
}

// esperar n unidades de Pausa; false si se cancela antes.
func (a *Aplicacion) esperar(ctx context.Context, n int) bool {
	p := a.Pausa
	if p == 0 {
		p = time.Second
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Duration(n) * p):
		return true
	}
}

// Aplicar verifica la versión firmada con la clave fijada en .env y aplica su
// configuración. Devuelve siempre un Resultado: fallida lleva el motivo.
func (a *Aplicacion) Aplicar(ctx context.Context, f ReleaseFirmada) Resultado {
	r, err := a.verificar(f)
	if err != nil {
		return a.resultado("", "fallida", err.Error())
	}
	if inst := VersionInstalada(a.ruta("versiones.env")); VueltaAtras(inst, r.Version) {
		return a.resultado(r.Version, "fallida", "version "+r.Version+" is older than the installed "+inst+": not applied")
	}
	// El umbral de dos firmas otra vez, aquí, antes de tocar .env (aplicarConfianza) o
	// versiones.env: no se fía de que lo mirara quien lanzó el auxiliar (C01, 2026-11-27).
	if err := a.comprobarUmbral(r, f); err != nil {
		return a.resultado(r.Version, "fallida", err.Error())
	}
	c := r.Nodo
	if a.Modo == ModoSensorRemoto {
		c = r.SensorRemoto
	}
	if c == nil {
		return a.resultado(r.Version, "fallida", "the version has no configuration for "+a.Modo)
	}
	if err := a.comprobarMotor(ctx); err != nil {
		return a.resultado(r.Version, "fallida", err.Error())
	}
	copia, retomada, err := a.copiaBuena()
	if err != nil {
		return a.resultado(r.Version, "fallida", "backup: "+err.Error())
	}
	// El diario: si este auxiliar muere a mitad (se reinicia Docker o la
	// máquina), el siguiente sabe que los ficheros están a medias y cuál es la
	// copia buena. Y el actualizador no reenvía el resultado de otra pasada.
	diario := a.resultado(r.Version, "aplicando", "")
	diario.Copia = copia
	if err := GuardarResultado(a.Dir, diario); err != nil {
		return a.resultado(r.Version, "fallida", "diario: "+err.Error())
	}
	if err := a.guardaPostgres(c); err != nil {
		return a.resultado(r.Version, "fallida", err.Error())
	}
	// Compose no reinicia un servicio porque cambie un fichero montado: si el
	// Caddyfile cambia, se reinicia https y se comprueba que aguanta.
	nuevoCaddy, hayCaddy := c.Ficheros["Caddyfile"]
	caddyCambia := a.Modo == ModoNodo && hayCaddy && hashDe(filepath.Join(copia, "Caddyfile")) != hashTexto(nuevoCaddy)
	// https se reinicia otra vez al volver atrás solo si llegó a arrancar con
	// el Caddyfile nuevo (aquí o en la pasada que se retoma).
	reiniciado := caddyCambia && retomada
	// La versión firmada que lee el sensor (su catálogo) va en la copia, como el resto: una
	// vuelta atrás, también la de una pasada retomada, la deja como estaba.
	salida, err := a.escribirYLevantar(ctx, r, c, f)
	if err == nil && caddyCambia {
		reiniciado = true
		salida, err = a.reiniciarHttps(ctx)
	}
	if err == nil {
		if a.Modo == ModoNodo {
			a.exportarRaiz(ctx)
		}
		return a.resultado(r.Version, "aplicada", a.avisoAislamiento)
	}
	detalle := fmt.Sprintf("%v\n%s", err, cola(salida, 20))
	a.Log("the configuration did not come up healthy; reverting to the previous one", "err", err)
	if e := a.restaurar(copia); e != nil {
		detalle += "\nthe files could not be restored: " + e.Error()
	} else if out, e := a.levantar(ctx); e != nil {
		detalle += "\nthe previous configuration did not come up healthy either: " + e.Error() + "\n" + cola(out, 10)
	} else if reiniciado {
		if out, e := a.reiniciarHttps(ctx); e != nil {
			detalle += "\nhttps did not come up healthy with the previous Caddyfile either: " + e.Error() + "\n" + cola(out, 5)
		}
	}
	return a.resultado(r.Version, "fallida", detalle)
}

// copiaBuena es la copia a la que volver si algo falla. Si una pasada
// anterior murió a medias (su diario sigue en «aplicando»), los ficheros de
// ahora no son buenos: vale la copia que hizo ella.
func (a *Aplicacion) copiaBuena() (copia string, retomada bool, err error) {
	if d, ok := LeerResultado(a.Dir); ok && d.Estado == "aplicando" && d.Copia != "" && filepath.Dir(d.Copia) == a.ruta(".respaldo") {
		if fi, err := os.Stat(d.Copia); err == nil && fi.IsDir() {
			a.Log("a previous application was left half-done: if anything fails, it is restored from its backup", "copia", d.Copia)
			return d.Copia, true, nil
		}
	}
	copia, err = a.respaldar()
	return copia, false, err
}

func (a *Aplicacion) reiniciarHttps(ctx context.Context) (string, error) {
	if out, err := a.compose(ctx, "restart", "https"); err != nil {
		return out, fmt.Errorf("could not restart https: %w", err)
	}
	return "", a.aguanta(ctx, "https")
}

// aguanta comprueba que un servicio sigue en marcha unos segundos después de
// arrancar: Caddy con un Caddyfile que no entiende arranca y se cae
// enseguida, en bucle, y `restart` no se entera.
func (a *Aplicacion) aguanta(ctx context.Context, servicio string) error {
	estado := func() (bool, float64, error) {
		lista, err := a.Docker.ListarConEtiqueta(ctx, "com.docker.compose.project="+a.Proyecto)
		if err != nil {
			return false, 0, err
		}
		for _, c := range lista {
			if c.Labels["com.docker.compose.service"] != servicio || c.Labels["com.docker.compose.oneoff"] == "True" {
				continue
			}
			i, err := a.Docker.Inspeccionar(ctx, c.ID)
			if err != nil {
				return false, 0, err
			}
			st, _ := i["State"].(map[string]any)
			corriendo, _ := st["Running"].(bool)
			reiniciando, _ := st["Restarting"].(bool)
			n, _ := i["RestartCount"].(float64)
			return corriendo && !reiniciando, n, nil
		}
		return false, 0, fmt.Errorf("there is no container for %s", servicio)
	}
	_, antes, err := estado()
	if err != nil {
		return err
	}
	if !a.esperar(ctx, 8) {
		return ctx.Err()
	}
	ok, despues, err := estado()
	if err != nil {
		return err
	}
	if !ok || despues != antes {
		return fmt.Errorf("%s does not stay up with the new configuration", servicio)
	}
	return nil
}

func (a *Aplicacion) resultado(version, estado, detalle string) Resultado {
	if len(detalle) > 4000 {
		detalle = detalle[len(detalle)-4000:]
	}
	return Resultado{Version: version, Estado: estado, Detalle: strings.TrimSpace(detalle), Cuando: a.ahora().UTC().Format(time.RFC3339)}
}

func (a *Aplicacion) verificar(f ReleaseFirmada) (Release, error) {
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil {
		return Release{}, fmt.Errorf("cannot read .env: %w", err)
	}
	get := func(k string) string { return env[k] }
	clave := ConfianzaDelEntorno(get)
	if clave.Legado == nil && len(clave.Claves) == 0 {
		return Release{}, errors.New("a valid PUBLICACION_CLAVES or PUBLICACION_CLAVE_PUBLICA is missing in .env")
	}
	edicion := EdicionDelAuxiliar(get, a.Modo)
	if edicion == "" {
		return Release{}, errors.New("this node's edition is unknown: EDICION is missing in .env")
	}
	r, err := VerificarEnNodo(clave, edicion, f)
	if err != nil {
		return r, err
	}
	// Con ancla, la raíz que trae la versión tiene que estar vigente al instalarla (con la hora
	// de la máquina o la de su última marca de tiempo firmada, la que sea posterior).
	return r, RaizVigente(clave, f, RelojFiable(a.Dir, a.ahora()))
}

// comprobarUmbral: ComprobarUmbral con lo que hay en la carpeta del nodo (sus claves, su
// .env, su versiones.env y sus ficheros).
func (a *Aplicacion) comprobarUmbral(r Release, f ReleaseFirmada) error {
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil {
		return fmt.Errorf("cannot read .env: %w", err)
	}
	versiones, _ := LeerEnv(a.ruta("versiones.env"))
	leer := func(n string) (string, bool) {
		b, err := os.ReadFile(a.ruta(n))
		return string(b), err == nil
	}
	conf := ConfianzaDelEntorno(func(k string) string { return env[k] })
	return ComprobarUmbral(conf, r, f, CambiosSensibles(r, a.Modo, env, versiones, leer))
}

// EdicionDelAuxiliar es la edición con la que el auxiliar liga cada versión, la misma
// que ve el actualizador que lo lanza: la de .env y, si .env no la dice, la del
// registro que le pone el compose por defecto (en el del nodo, ghcr.io: Community; en
// el del sensor remoto no hay valor por defecto). Vacía: no se sabe, y el auxiliar no
// aplica nada (falla cerrado). Antes, sin EDICION ni REGISTRO en .env, aceptaba una
// versión de cualquier edición firmada con una clave de confianza.
func EdicionDelAuxiliar(get func(string) string, modo string) string {
	if e := EdicionDelNodo(get); e != "" {
		return e
	}
	if modo == ModoNodo && strings.TrimSpace(get("EDICION")) == "" && strings.TrimSpace(get("REGISTRO")) == "" {
		return EdicionDelNodo(func(k string) string { return map[string]string{"REGISTRO": RegistroPorDefectoNodo}[k] })
	}
	return ""
}

// RegistroPorDefectoNodo: el REGISTRO que da despliegue/nodo/compose.yml al
// actualizador cuando .env no lo trae («${REGISTRO:-ghcr.io}»).
const RegistroPorDefectoNodo = "ghcr.io"

// comprobarMotor: antes de tocar nada, el motor tiene que contestar y no ser
// más antiguo que el mínimo (docker-compose negocia su versión por su cuenta;
// el auxiliar, con la misma que el sensor).
func (a *Aplicacion) comprobarMotor(ctx context.Context) error {
	_, err := a.Docker.Negociar(ctx)
	return err
}

// respaldar copia los ficheros del nodo en .respaldo/<UTC>/ y deja solo las últimas copias.
func (a *Aplicacion) respaldar() (string, error) {
	base := a.ruta(".respaldo")
	dir := filepath.Join(base, a.ahora().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, n := range respaldados {
		b, err := os.ReadFile(a.ruta(n))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, permisoDe(a.ruta(n))); err != nil {
			return "", err
		}
	}
	if copias, err := os.ReadDir(base); err == nil && len(copias) > copiasQueSeGuardan {
		nombres := make([]string, 0, len(copias))
		for _, c := range copias {
			nombres = append(nombres, c.Name())
		}
		slices.Sort(nombres)
		for _, n := range nombres[:len(nombres)-copiasQueSeGuardan] {
			_ = os.RemoveAll(filepath.Join(base, n))
		}
	}
	return dir, nil
}

// restaurar devuelve los ficheros a como estaban en la copia; los que no
// existían antes se quitan. La CA del nodo de ahora se conserva (conservarCA).
func (a *Aplicacion) restaurar(copia string) (err error) {
	volverCA := a.conservarCA()
	defer func() { err = errors.Join(err, volverCA()) }()
	for _, n := range respaldados {
		b, err := os.ReadFile(filepath.Join(copia, n))
		if errors.Is(err, os.ErrNotExist) {
			if n != ".env" {
				_ = os.Remove(a.ruta(n))
			}
			continue
		}
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(a.ruta(n)), 0o755); err != nil {
			return err
		}
		if err := escribirAtomico(a.ruta(n), b, permisoDe(filepath.Join(copia, n))); err != nil {
			return err
		}
	}
	return nil
}

// Con o sin registro delante (${TERCEROS:-docker.io/library}/postgres:17, docs/diseno/proxy-salida.md).
var postgresMayor = regexp.MustCompile(`image:\s*["']?(?:\S*/)?postgres:(\d+)`)

// guardaPostgres impide cambiar de versión mayor de Postgres: sus datos no
// se migran solos y volver atrás no sería posible.
func (a *Aplicacion) guardaPostgres(c *Configuracion) error {
	if a.Modo != ModoNodo {
		return nil
	}
	actual, err := os.ReadFile(a.ruta("compose.yml"))
	if err != nil {
		return nil
	}
	antes := postgresMayor.FindSubmatch(actual)
	despues := postgresMayor.FindStringSubmatch(c.Ficheros["compose.yml"])
	if antes != nil && despues != nil && string(antes[1]) != despues[1] {
		return fmt.Errorf("the version changes Postgres from %s to %s: it is not applied automatically (data is not migrated)", antes[1], despues[1])
	}
	return nil
}

func (a *Aplicacion) escribirYLevantar(ctx context.Context, r Release, c *Configuracion, f ReleaseFirmada) (string, error) {
	if err := a.borrarAnteriores(ctx); err != nil {
		return "", err
	}
	for nombre, texto := range c.Ficheros {
		// Lo que no cambia no se toca: reescribirlo cambiaría el inodo de un
		// fichero que un contenedor tiene montado.
		if actual, err := os.ReadFile(a.ruta(nombre)); err == nil && string(actual) == texto {
			continue
		}
		if err := escribirAtomico(a.ruta(nombre), []byte(texto), 0o644); err != nil {
			return "", err
		}
	}
	if err := a.completarEnv(c); err != nil {
		return "", fmt.Errorf(".env: %w", err)
	}
	if err := a.aplicarConfianza(r); err != nil {
		return "", fmt.Errorf(".env (trusted keys): %w", err)
	}
	if err := a.guardarFirmada(f); err != nil {
		return "", fmt.Errorf("signed version for the sensor: %w", err)
	}
	if err := EscribirVersiones(a.ruta("versiones.env"), r, true); err != nil {
		return "", fmt.Errorf("versiones.env: %w", err)
	}
	// Ficheros que el compose monta: tienen que existir, o Docker crearía un
	// directorio en su lugar. Vacíos hasta que haya algo que poner.
	montado := "ca-raiz.crt"
	if a.Modo == ModoSensorRemoto {
		montado = "ca-consola.crt"
	}
	// Es una raíz pública y la lee el sensor, que no es root (65532): 0644 siempre. Una
	// instalación con umask 077 la dejaba en 0600 y el sensor no arrancaba («open
	// /ca/consola.crt: permission denied»); así se cura también con la versión siguiente.
	// Con Lstat: un enlace (a .env, por ejemplo) no se sigue ni se toca aquí; lo sustituye
	// el paso de la raíz (escribirEnSuSitio).
	if fi, err := os.Lstat(a.ruta(montado)); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(a.ruta(montado), nil, 0o644); err != nil {
			return "", err
		}
	} else if err == nil && fi.Mode().IsRegular() && fi.Mode().Perm() != 0o644 {
		if err := os.Chmod(a.ruta(montado), 0o644); err != nil {
			return "", err
		}
	}
	if out, err := a.compose(ctx, "config", "-q"); err != nil {
		return out, fmt.Errorf("compose.yml is not valid: %w", err)
	}
	if err := a.descargarImagenes(ctx); err != nil {
		return "", err
	}
	// Con la imagen del sensor de la versión ya descargada: si la máquina deja que su
	// carpeta reciba los montajes de los discos de las trampas (docs/diseno/discos-trampa.md).
	a.asegurarPropagacion(ctx)
	// Y el aislamiento de las trampas que instalar.sh pone a los nodos nuevos (perfil
	// AppArmor y sd-discos): antes de levantar, para que sd-motor arranque con él.
	a.avisoAislamiento = a.asegurarAislamiento(ctx)
	// Las redes de trampas de antes del nombre fijo del puente (SEN-5), rehechas.
	if aviso := a.rehacerRedesTrampas(ctx); aviso != "" {
		a.avisoAislamiento = strings.TrimSpace(a.avisoAislamiento + "\n" + aviso)
	}
	if _, ok := c.Ficheros["Caddyfile"]; ok && a.Modo == ModoNodo {
		// Antes de levantar nada: que Caddy, con su imagen de esta versión, lo acepte.
		if out, err := a.compose(ctx, "run", "--rm", "--no-deps", "-T", "--pull", "never",
			"--entrypoint", "caddy", "https", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); err != nil {
			return out, fmt.Errorf("Caddy does not accept the Caddyfile of the version: %w", err)
		}
	}
	return a.levantar(ctx)
}

func (a *Aplicacion) levantar(ctx context.Context) (string, error) {
	return a.compose(ctx, "up", "-d", "--wait", "--wait-timeout", "180", "--pull", "never", "--remove-orphans")
}

// borrarAnteriores quita los contenedores «-anterior» parados que pudo dejar
// un actualizador viejo: compose los vería como réplicas del mismo servicio.
func (a *Aplicacion) borrarAnteriores(ctx context.Context) error {
	lista, err := a.Docker.ListarConEtiqueta(ctx, "com.docker.compose.project="+a.Proyecto)
	if err != nil {
		return err
	}
	for _, c := range lista {
		for _, n := range c.Names {
			if strings.HasSuffix(n, "-anterior") && c.State != "running" {
				if err := a.Docker.Borrar(ctx, c.ID); err != nil {
					return err
				}
				a.Log("previous container removed", "nombre", n)
			}
		}
	}
	return nil
}

// completarEnv añade a .env las variables que falten. Nunca cambia una que ya exista.
func (a *Aplicacion) completarEnv(c *Configuracion) error {
	if c.Entorno == nil {
		return nil
	}
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil {
		return err
	}
	var nuevas []string
	claves := make([]string, 0, len(c.Entorno.Nuevas))
	for k := range c.Entorno.Nuevas {
		claves = append(claves, k)
	}
	slices.Sort(claves)
	for _, k := range claves {
		if _, ya := env[k]; !ya {
			nuevas = append(nuevas, k+"="+c.Entorno.Nuevas[k])
		}
	}
	for _, k := range c.Entorno.Generar {
		if _, ya := env[k]; !ya {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			nuevas = append(nuevas, k+"="+hex.EncodeToString(b))
		}
	}
	if len(nuevas) == 0 {
		return nil
	}
	actual, err := os.ReadFile(a.ruta(".env"))
	if err != nil {
		return err
	}
	if len(actual) > 0 && !bytes.HasSuffix(actual, []byte("\n")) {
		actual = append(actual, '\n')
	}
	actual = append(actual, []byte(strings.Join(nuevas, "\n")+"\n")...)
	return escribirAtomico(a.ruta(".env"), actual, 0o600)
}

// FicheroFirmada es donde queda la versión firmada aplicada, tal cual: el sensor la lee de
// solo lectura (carpeta firmado/ montada en /firmado) y se queda con su catálogo (SEN-3).
// Es una carpeta y no un fichero suelto porque montar un fichero ata su inodo, y se
// reescribe con un rename.
const FicheroFirmada = "firmado/version.json"

func (a *Aplicacion) guardarFirmada(f ReleaseFirmada) error { return GuardarFirmada(a.Dir, f) }

// MarcaCatalogo, junto a la versión firmada: desde que existe, el sensor exige el catálogo
// (sin él, o sin fichero, no arranca nada nuevo). La dejan los instaladores y el
// actualizador; la consola no puede escribir en la máquina, así que no la puede quitar.
const MarcaCatalogo = "firmado/exigir"

// GuardarFirmada deja la versión firmada en <dir>/firmado/version.json. También la usa el
// actualizador cuando la versión solo cambia imágenes (la de Community, sin configuración).
// Una versión sin catálogo no sustituye a una que lo tiene: apagaría SEN-3 sin decir nada.
func GuardarFirmada(dir string, f ReleaseFirmada) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var nueva Release
	_ = json.Unmarshal([]byte(f.Release), &nueva)
	ruta := filepath.Join(dir, FicheroFirmada)
	if nueva.Catalogo == nil {
		if previa, err := os.ReadFile(ruta); err == nil {
			var pf ReleaseFirmada
			var pr Release
			if json.Unmarshal(previa, &pf) == nil && json.Unmarshal([]byte(pf.Release), &pr) == nil && pr.Catalogo != nil {
				return nil
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(ruta), 0o755); err != nil {
		return err
	}
	// El sensor la lee sin ser root. Los instalar.sh crean la carpeta con umask 077 (700, de
	// root) y MkdirAll no cambia una que ya existe: en un nodo instalado así, el sensor no
	// podía leer el catálogo y no arrancaba ninguna trampa.
	if err := os.Chmod(filepath.Dir(ruta), 0o755); err != nil {
		return err
	}
	if err := escribirAtomico(ruta, b, 0o644); err != nil {
		return err
	}
	if nueva.Catalogo != nil {
		return escribirAtomico(filepath.Join(dir, MarcaCatalogo), []byte("1\n"), 0o644)
	}
	return nil
}

// aplicarConfianza deja en .env las claves en las que confiar que trae la versión
// (PUBLICACION_CLAVES) y, si lo dice, vacía la de legado. A diferencia de completarEnv, sí
// cambia lo que ya hay: es lo que permite cambiar de clave sin reinstalar. La versión ya
// se comprobó con lo que se confiaba antes, y una versión firmada ya puede cambiar el
// compose entero, así que esto no da poder nuevo a quien la firma.
func (a *Aplicacion) aplicarConfianza(r Release) error {
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil {
		return err
	}
	conf := ConfianzaDelEntorno(func(k string) string { return env[k] })
	if conf.Raiz != nil || conf.raizMal != nil {
		return a.aplicarRaiz(conf, r)
	}
	if r.Confianza == nil {
		return nil
	}
	fijar := map[string]string{"PUBLICACION_CLAVES": strings.TrimSpace(r.Confianza.Claves)}
	// La primera vez que llega el ancla: desde aquí, el nodo solo se fía de la raíz.
	// validarAncla ya comprobó que la raíz vale contra ella y que las listas son las suyas.
	if ancla := strings.TrimSpace(r.Confianza.Raiz); ancla != "" && r.Raiz != nil {
		c, err := LeerRaizDeConfianza(ancla, 0)
		if err != nil {
			return err
		}
		raiz, _, err := verificarRaizFirmas(c, *r.Raiz)
		if err != nil {
			return err
		}
		return fijarVariables(a.ruta(".env"), variablesDeRaiz(raiz, EdicionDelAuxiliar(func(k string) string { return env[k] }, a.Modo)))
	}
	if r.Confianza.RetirarLegado {
		fijar["PUBLICACION_CLAVE_PUBLICA"] = ""
	}
	if m := strings.TrimSpace(r.Confianza.Marcas); m != "" {
		fijar["PUBLICACION_MARCAS"] = m
	}
	// Las de Community para el paso tras la baja (D3-A): se guardan sin usar.
	if c := strings.TrimSpace(r.Confianza.Community); c != "" {
		fijar[VariableClavesCommunity] = c
	}
	return fijarVariables(a.ruta(".env"), fijar)
}

// aplicarRaiz: en un nodo con ancla, el .env se queda con lo que dice la raíz que trae la
// versión (ya comprobada en Verificar): las listas, la de legado, y el ancla y la versión de la
// raíz, que así avanza en una rotación y no deja volver a una raíz anterior. Lo que la versión
// diga en `confianza` no cuenta: las listas solo las cambia la raíz.
func (a *Aplicacion) aplicarRaiz(conf Confianza, r Release) error {
	if conf.raizMal != nil {
		return conf.raizMal
	}
	if r.Raiz == nil {
		return errors.New("the version does not carry the signing root this node requires")
	}
	raiz, _, err := verificarRaizFirmas(*conf.Raiz, *r.Raiz)
	if err != nil {
		return err
	}
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil {
		return err
	}
	return fijarVariables(a.ruta(".env"), variablesDeRaiz(raiz, EdicionDelAuxiliar(func(k string) string { return env[k] }, a.Modo)))
}

// variablesDeRaiz: lo que deja en el .env una raíz aceptada. Las listas, solo las de la edición
// del nodo (A3: a un nodo Cloud no le vale una clave de Community, ni al revés). Las de Community
// para el paso tras la baja (D3-A) salen también de ella, solo en Cloud.
func variablesDeRaiz(r Raiz, edicion string) map[string]string {
	usos := map[string][]string{"cloud": {"cloud", "licencias", "delegaciones"}, "community": {"community", "delegaciones"}}
	deUsos := func(u []string) string {
		var l []string
		for _, p := range strings.Split(r.Claves, ",") {
			if uso, _, ok := strings.Cut(strings.TrimSpace(p), ":"); ok && slices.Contains(u, uso) {
				l = append(l, strings.TrimSpace(p))
			}
		}
		return strings.Join(l, ",")
	}
	claves := strings.TrimSpace(r.Claves)
	if u, ok := usos[edicion]; ok {
		claves = deUsos(u)
	}
	fijar := map[string]string{
		"PUBLICACION_CLAVES":        claves,
		"PUBLICACION_CLAVE_PUBLICA": strings.TrimSpace(r.Legado),
		"PUBLICACION_RAIZ":          RaizDeConfianza{Claves: r.Raiz.Claves, Umbral: r.Raiz.Umbral}.Ancla(),
		"PUBLICACION_RAIZ_VERSION":  strconv.FormatInt(r.Version, 10),
	}
	if m := strings.TrimSpace(r.Marcas); m != "" {
		fijar["PUBLICACION_MARCAS"] = m
	}
	if c := deUsos(usos["community"]); edicion == "cloud" && MotivoClavesCommunity(c) == "" {
		fijar[VariableClavesCommunity] = c
	}
	return fijar
}

// fijarVariables cambia (o añade al final) esas variables de un .env, sin tocar el resto.
// A diferencia de fijarEnv (ca.go), un valor vacío deja la variable vacía, no la quita.
func fijarVariables(ruta string, fijar map[string]string) error {
	actual, err := os.ReadFile(ruta)
	if err != nil {
		return err
	}
	hecho := map[string]bool{}
	lineas := strings.Split(strings.TrimRight(string(actual), "\n"), "\n")
	for i, l := range lineas {
		k, _, ok := strings.Cut(l, "=")
		if v, cambia := fijar[strings.TrimSpace(k)]; ok && cambia {
			lineas[i] = strings.TrimSpace(k) + "=" + v
			hecho[strings.TrimSpace(k)] = true
		}
	}
	claves := make([]string, 0, len(fijar))
	for k := range fijar {
		claves = append(claves, k)
	}
	slices.Sort(claves)
	for _, k := range claves {
		if !hecho[k] {
			lineas = append(lineas, k+"="+fijar[k])
		}
	}
	return escribirAtomico(ruta, []byte(strings.Join(lineas, "\n")+"\n"), 0o600)
}

func (a *Aplicacion) descargarImagenes(ctx context.Context) error {
	out, err := a.compose(ctx, "config", "--images")
	if err != nil {
		return fmt.Errorf("cannot list the images: %w", err)
	}
	for _, img := range strings.Fields(out) {
		if err := a.Docker.AsegurarImagen(ctx, img); err != nil {
			return fmt.Errorf("image %s: %w", img, err)
		}
	}
	return nil
}

func (a *Aplicacion) compose(ctx context.Context, args ...string) (string, error) {
	// Con el cerrojo del instalador (cerrojo.go): que no recreen a la vez el mismo contenedor.
	if !composeSinCerrojo(args) {
		soltar, err := CerrojoCompose(ctx, a.Dir, a.EsperaCerrojo)
		if err != nil {
			return "", err
		}
		defer soltar()
	}
	base := []string{
		"-p", a.Proyecto, "--project-directory", a.Dir,
		"-f", a.ruta("compose.yml"),
		"--env-file", a.ruta(".env"), "--env-file", a.ruta("versiones.env"),
	}
	cmd := exec.CommandContext(ctx, a.Compose, append(base, args...)...)
	cmd.Env = append(os.Environ(), "HOME=/tmp", "DOCKER_HOST=unix:///var/run/docker.sock")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func hashDe(ruta string) string {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return hashTexto(string(b))
}

func hashTexto(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// GuardarResultado deja el resultado en <dir>/.aplicacion.json, para que el
// actualizador lo vuelva a informar si la consola no lo recibió.
func GuardarResultado(dir string, r Resultado) error {
	b, _ := json.MarshalIndent(r, "", "\t")
	return escribirAtomico(filepath.Join(dir, ".aplicacion.json"), b, 0o600)
}

// LeerResultado lee el último resultado del auxiliar; ok=false si no hay.
func LeerResultado(dir string) (Resultado, bool) {
	var r Resultado
	b, err := os.ReadFile(filepath.Join(dir, ".aplicacion.json"))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return r, false
	}
	return r, true
}

// LeerEnv lee un fichero .env de compose: CLAVE=valor por línea, con
// comentarios y comillas dobles o simples opcionales alrededor del valor.
func LeerEnv(ruta string) (map[string]string, error) {
	b, err := leerFicheroNormal(ruta, topeFicheroEstado)
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		env[strings.TrimSpace(k)] = v
	}
	return env, nil
}

// topeFicheroEstado es lo más que se lee de un fichero de estado del nodo (.env, versiones.env,
// la versión firmada, la referencia de integridad): son de unos KiB; el tope evita que uno
// enorme, o un enlace a /dev/zero, llene la memoria del actualizador.
const topeFicheroEstado = 4 << 20

// leerFicheroNormal lee un fichero de estado del nodo solo si es un fichero normal (ni enlace
// simbólico, ni tubería, ni dispositivo: abrir una tubería sin escritor dejaría colgado al
// actualizador) y no pasa de max bytes.
func leerFicheroNormal(ruta string, max int64) ([]byte, error) {
	fi, err := os.Lstat(ruta)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(ruta))
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(ruta), max)
	}
	f, err := os.Open(ruta)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(ruta), max)
	}
	return b, nil
}

func escribirAtomico(ruta string, b []byte, permiso os.FileMode) error {
	return escribirAtomicoEn(ruta, ruta+".tmp", b, permiso)
}

// escribirAtomicoEn escribe en un temporal y lo renombra encima: o queda el fichero viejo o el
// nuevo, también si el disco se llena o la máquina se apaga a mitad.
//   - El temporal se crea de nuevo (O_EXCL, tras quitar un resto): si alguien dejó allí un
//     enlace simbólico, no se escribe a través de él, y nace ya con el modo final, sin una
//     ventana con el del umask.
//   - Se sincroniza antes del rename (y la carpeta después): sin ello, un apagón entre el rename
//     y el volcado deja un fichero vacío donde estaban el .env o versiones.env.
//   - Si algo falla, el temporal se quita: no deja medio disco ocupado ni un .env a medias.
func escribirAtomicoEn(ruta, base string, b []byte, permiso os.FileMode) (err error) {
	limpiarTemporales(base)
	// Nombre propio de esta escritura: con uno fijo, dos escritores del mismo fichero se
	// quitaban el temporal el uno al otro y el rename podía publicar el medio escrito del otro.
	var azar [8]byte
	if _, err := rand.Read(azar[:]); err != nil {
		return err
	}
	tmp := base + "-" + hex.EncodeToString(azar[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, permiso)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	// El umask pudo quitar bits y los permisos de ejecución de un guion no: el modo es el pedido.
	if err = f.Chmod(permiso); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, ruta); err != nil {
		return err
	}
	if d, e := os.Open(filepath.Dir(ruta)); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// limpiarTemporales quita los restos de escrituras que no acabaron (un apagón, un kill):
// el temporal de siempre (base) y los de nombre propio (base-<azar>) de más de diez
// minutos; los recientes pueden ser de otra escritura en marcha.
func limpiarTemporales(base string) {
	if fi, err := os.Lstat(base); err == nil && !fi.IsDir() {
		_ = os.Remove(base)
	}
	restos, _ := filepath.Glob(escaparGlob(base) + "-????????????????")
	for _, r := range restos {
		if fi, err := os.Lstat(r); err == nil && !fi.IsDir() && time.Since(fi.ModTime()) > 10*time.Minute {
			_ = os.Remove(r)
		}
	}
}

func escaparGlob(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(s)
}

func permisoDe(ruta string) os.FileMode {
	if fi, err := os.Stat(ruta); err == nil {
		return fi.Mode().Perm()
	}
	return 0o644
}

// cola devuelve las últimas n líneas de un texto.
func cola(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// exportarRaiz copia la raíz (pública) de la CA interna del nodo a
// ca-raiz.crt, legible: la consola la necesita para las líneas de
// instalación de sensores remotos, y la carpeta de Caddy solo la lee root.
// Lo que sale de Caddy no se escribe tal cual: solo un certificado de CA
// válido, encima del fichero que la consola ya monta. Si falla no pasa nada
// grave: la consola lo explica y se reintenta en la próxima versión.
func (a *Aplicacion) exportarRaiz(ctx context.Context) {
	env, err := LeerEnv(a.ruta(".env"))
	if err != nil || (env["TLS_MODO"] != "" && env["TLS_MODO"] != "interno") {
		return
	}
	if env["CA_NODO"] == "nodo" || lineaCANodoPerdida(a.Dir, env, a.Log) {
		// Con la CA propia, la raíz en uso es la suya, con límite de nombres. La CA
		// local de Caddy, si queda, es un resto por destruir: nunca se vuelve a
		// publicar (auditoría del 2026-11-14).
		ca, err := canodo.Leer(a.ruta(DirCA))
		if err != nil {
			a.Log("could not read the node CA", "err", err)
			return
		}
		a.publicarRaiz(ctx, ca.RaizPEM())
		return
	}
	tmp, err := os.MkdirTemp("", "raiz")
	if err != nil {
		a.Log("could not copy the node CA root", "err", err)
		return
	}
	defer os.RemoveAll(tmp)
	copia := filepath.Join(tmp, "raiz.crt")
	var raiz []byte
	for i := 0; i < 5 && raiz == nil; i++ {
		// Caddy crea su CA al arrancar: puede tardar unos segundos.
		if i > 0 && !a.esperar(ctx, 3) {
			return
		}
		_ = os.RemoveAll(copia)
		out, err := a.compose(ctx, "cp", "https:/data/caddy/pki/authorities/local/root.crt", copia)
		if err == nil {
			raiz, err = raizDeCA(copia)
		}
		if err != nil && i == 4 {
			a.Log("could not copy the node CA root", "err", err, "salida", cola(out, 3))
		}
	}
	if raiz == nil {
		// Al menos, que la que ya hubiera (de un instalador anterior) sea legible.
		if raiz, err = raizDeCA(a.ruta("ca-raiz.crt")); err != nil {
			return
		}
	}
	a.publicarRaiz(ctx, raiz)
}

// publicarRaiz deja la raíz en ca-raiz.crt y, si es otro fichero, reinicia la
// consola, que sigue viendo el que montó hasta entonces.
func (a *Aplicacion) publicarRaiz(ctx context.Context, raiz []byte) {
	nuevo, err := escribirEnSuSitio(a.ruta("ca-raiz.crt"), raiz, 0o644)
	if err != nil {
		a.Log("could not write ca-raiz.crt", "err", err)
		return
	}
	if nuevo {
		if out, err := a.compose(ctx, "restart", "consola"); err != nil {
			a.Log("could not restart the console after writing ca-raiz.crt", "err", err, "salida", cola(out, 3))
		}
	}
}

// raizDeCA solo da por bueno un fichero normal (no un enlace) con un único
// certificado de CA, y devuelve ese certificado recodificado, nada más.
func raizDeCA(ruta string) ([]byte, error) {
	// Se abre una vez, sin seguir un enlace (O_NOFOLLOW) ni esperar a un FIFO
	// (O_NONBLOCK), y se mira y se lee ESE descriptor: entre un Lstat y un ReadFile
	// por ruta cabía cambiar el fichero por un enlace (auditoría del 2026-11-24, S-06).
	f, err := os.OpenFile(ruta, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is not a regular file", filepath.Base(ruta))
		}
		return nil, err
	}
	defer f.Close()
	const tope = 64 << 10
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > tope {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(ruta))
	}
	b, err := io.ReadAll(io.LimitReader(f, tope+1))
	if err != nil {
		return nil, err
	}
	if len(b) > tope {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(ruta))
	}
	bloque, resto := pem.Decode(b)
	if bloque == nil || bloque.Type != "CERTIFICATE" || len(bytes.TrimSpace(resto)) > 0 {
		return nil, fmt.Errorf("%s is not a single certificate", filepath.Base(ruta))
	}
	cert, err := x509.ParseCertificate(bloque.Bytes)
	if err != nil || !cert.IsCA {
		return nil, fmt.Errorf("%s is not a CA certificate", filepath.Base(ruta))
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bloque.Bytes}), nil
}

// escribirEnSuSitio escribe encima del fichero que ya hay, sin cambiarle el
// inodo: un contenedor que lo monta suelto sigue viendo el mismo fichero y
// lee el contenido nuevo. Nunca sigue un enlace: si en su lugar hay un enlace
// u otra cosa, se quita y se crea un fichero nuevo (nuevo = true).
func escribirEnSuSitio(ruta string, b []byte, permiso os.FileMode) (nuevo bool, err error) {
	fi, err := os.Lstat(ruta)
	if err == nil && fi.Mode().IsRegular() {
		if actual, e := os.ReadFile(ruta); e == nil && bytes.Equal(actual, b) && fi.Mode().Perm() == permiso {
			return false, nil
		}
		f, err := os.OpenFile(ruta, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return false, err
		}
		_, err = f.Write(b)
		if e := f.Chmod(permiso); err == nil {
			err = e
		}
		if e := f.Close(); err == nil {
			err = e
		}
		return false, err
	}
	if err == nil {
		if err := os.RemoveAll(ruta); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, escribirAtomico(ruta, b, permiso)
}
