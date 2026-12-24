// SPDX-License-Identifier: AGPL-3.0-only

// Banco de pruebas de una trampa: la despliega con el mismo código que el
// sensor (endurecida, en su red aislada), la ataca desde contenedores con las
// órdenes de su prueba y comprueba que sus registros dan los eventos
// esperados, traducidos con el mismo adaptador. No hace falta consola.
//
// Lo normal es lanzarlo con herramientas/probar-trampa.sh <módulo>, que
// construye la imagen y pasa a JSON el manifiesto y su prueba.
//
//	probartrampa -manifiesto m.json -prueba p.json [-imagen local/x:prueba]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/accesos"
	"github.com/kinomakino/sugardaddy/sensor/internal/adaptador"
	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
	"github.com/kinomakino/sugardaddy/sensor/internal/seguidor"
)

var conservar bool

// lleno: llenar el espacio acotado de la trampa antes de atacarla (lleno.go).
var lleno bool

// accesosLinux: un probartrampa para Linux que hace de sensor de los accesos cebo
// desde un contenedor. En macOS (OrbStack, Docker Desktop) un contenedor no llega a
// un socket unix creado en el anfitrión; sí a uno creado por otro contenedor en la
// misma carpeta compartida. probar-trampa.sh lo pasa solo en macOS.
var accesosLinux string

// El banco del modo «IP propia» (docs/diseno/red.md §5, manual H76 §2.4): la
// subred fija de pruebas del banco (la del ejemplo del manual), donde la
// trampa va con IP fija y su atacante coincide con ella en capa 2: los
// dos enchufes crudos ven las mismas tramas (en un puente Linux el
// unknown-unicast se inunda) y la multidifusión pasa. IP fijas para que
// los eventos del banco digan siempre lo mismo; las de los ataques
// (.10, .11, .20-.29, .30) no son de nadie: eso es lo que prueba.
const (
	subredBanco     = "172.31.201.0/24"
	redBanco        = "sd-banco-ip-propia"
	ipTrampaBanco   = "172.31.201.2"
	ipAtacanteBanco = "172.31.201.50"
)

// Prueba es el prueba.yaml del módulo, pasado a JSON.
type Prueba struct {
	Parametros map[string]any `json:"parametros"`
	// Mundo: lo que la consola mandaría en ${sd.mundo} (la empresa común a las
	// trampas del sensor). Vacío: la trampa usa el suyo.
	Mundo string `json:"mundo"`
	// Marca y Migas: lo que la consola mandaría en ${sd.marca} (64 hex) y
	// ${sd.migas} («modulo,ip,puerto;…»). Vacíos: la trampa no marca ni nombra.
	Marca string `json:"marca"`
	Migas string `json:"migas"`
	// Accesos: lo que la consola mandaría al sensor para ${sd.accesos} (claves de
	// 64 hex de las trampas que reparten accesos cebo). El banco hace de sensor:
	// se quedan aquí y la trampa pregunta por su socket. Vacío: no acepta ninguno.
	Accesos string `json:"accesos"`
	// Segundos que se deja arrancar a la trampa antes de atacarla.
	Arranque int      `json:"arranque"`
	Ataques  []Ataque `json:"ataques"`
	// Eventos que tienen que salir, cada uno al menos una vez.
	Espera []Esperado `json:"espera"`
	// Segundos que se esperan los eventos tras el último ataque.
	Tiempo int `json:"tiempo"`
	// Canario: antes de atacarla se le hace el toque del canario de la consola
	// y tiene que dar un evento (canario.go). Lo pone manifiesto-json.ts: sí
	// en las que la consola toca sola.
	Canario bool `json:"canario"`
}

type Ataque struct {
	// "atacante" es la imagen de herramientas/atacante; si no, una fijada por digest.
	Imagen string   `json:"imagen"`
	Orden  []string `json:"orden"`
	// El ataque puede fallar (p. ej. un login rechazado a propósito).
	PuedeFallar bool `json:"puedeFallar"`
}

type Esperado struct {
	Accion    string `json:"accion"`
	Severidad string `json:"severidad"`
	Usuario   string `json:"usuario"`
	// Campos de detalle que tienen que contener ese texto.
	Detalle map[string]string `json:"detalle"`
	// Si el evento dice que hubo sesión completa (nil: da igual).
	Conexion *bool `json:"conexion"`
	// SoloBanco: el banco lo exige, la prueba real (herramientas/prueba-real) lo salta: en un
	// nodo real el ritmo del sensor puede omitirlo por diseño. Lo lee planear.ts.
	SoloBanco bool `json:"soloBanco"`
}

func main() {
	rutaM := flag.String("manifiesto", "", "manifiesto de la trampa en JSON")
	rutaP := flag.String("prueba", "", "prueba de la trampa en JSON")
	imagen := flag.String("imagen", "", "imagen local que sustituye a la del manifiesto")
	atacante := flag.String("atacante", "sd-prueba/atacante:local", "imagen de herramientas/atacante")
	socket := flag.String("docker", "/var/run/docker.sock", "socket de Docker")
	datos := flag.String("datos", "", "carpeta de datos (por defecto, una temporal)")
	motorSeguro := flag.String("motor", "", "socket de sd-motor: la trampa se crea a través de él, como en un nodo (docs/diseno/aislamiento-trampas.md); el atacante y la red de banco, con -docker")
	licenciaRuta := flag.String("licencia", "", "fichero con la licencia de pago firmada, que se monta en la trampa")
	flag.BoolVar(&conservar, "conservar", false, "no retirar la trampa al acabar (para mirar qué ha pasado)")
	flag.BoolVar(&soloCanario, "solo-canario", false, "solo desplegarla y comprobar el toque del canario, sin atacarla (herramientas/probar-canario.sh)")
	flag.BoolVar(&lleno, "lleno", false, "llenar antes sus tmpfs con ficheros viejos y darle tiempo a recuperarse (docs/diseno/espacio-trampas.md)")
	flag.StringVar(&accesosLinux, "accesos-linux", "", "probartrampa para Linux con el que hacer de sensor de los accesos cebo desde un contenedor (macOS)")
	servir := flag.String("servir-accesos", "", "solo hacer de sensor de los accesos cebo en esta carpeta, con las claves de SD_CLAVES (lo lanza -accesos-linux)")
	flag.Parse()
	if *servir != "" {
		srv := accesos.Nuevo(func(t string, n int) { fmt.Println("aviso: tope de preguntas de accesos cebo:", t, n) })
		srv.Poner(map[string]accesos.Trampa{"banco": {Dir: *servir, Claves: os.Getenv("SD_CLAVES")}})
		select {}
	}
	if err := probar(*rutaM, *rutaP, *imagen, *atacante, *socket, *motorSeguro, *datos, *licenciaRuta); err != nil {
		fmt.Fprintln(os.Stderr, "FALLA:", err)
		os.Exit(1)
	}
	if soloCanario {
		fmt.Println("BIEN: el toque del canario da evento")
		return
	}
	fmt.Println("BIEN: la trampa da los eventos esperados")
}

func leerJSON(ruta string, v any) error {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// subredSinAnfitrion comprueba que ninguna dirección IPv4 LOCAL del
// anfitrión caiga dentro de la subred del banco (hallazgo 8 de la revisión):
// la subred del banco es fija y sus IP van sin sondeo a un puente sandbox; si
// este anfitrión tiene esa subred de verdad (p. ej. la LAN de producción del
// cliente siendo justo 172.31.201.0/24), crear el puente choca con la ruta
// local y las IP fijas pisarían a equipos reales. Una red conectada de
// verdad siempre trae una dirección de interfaz: net.InterfaceAddrs.
func subredSinAnfitrion(subred netip.Prefix) error {
	dir, err := net.InterfaceAddrs()
	if err != nil {
		// Sin poder mirar las direcciones locales no se puede afirmar que
		// la subred esté libre: se dice y no se arranca el banco.
		return fmt.Errorf("no se pudieron leer las direcciones locales del anfitrión: %w", err)
	}
	return subredSin(subred, dir)
}

// subredSin: la comprobación de arriba, suelta para probarla con
// direcciones fijas.
func subredSin(subred netip.Prefix, direcciones []net.Addr) error {
	for _, a := range direcciones {
		ipn, es := a.(*net.IPNet)
		if !es {
			continue
		}
		v4 := ipn.IP.To4()
		if v4 == nil {
			continue
		}
		var b [4]byte
		copy(b[:], v4)
		if subred.Contains(netip.AddrFrom4(b)) {
			return fmt.Errorf("la subred del banco %s la tiene de verdad este anfitrión (dirección %s): el banco no se lanza aquí, pisaría la red del cliente", subred, netip.AddrFrom4(b))
		}
	}
	return nil
}

func probar(rutaM, rutaP, imagen, atacante, socket, motorSeguro, datos, licenciaRuta string) error {
	var m plan.Manifiesto
	var p Prueba
	if err := leerJSON(rutaM, &m); err != nil {
		return fmt.Errorf("manifiesto: %w", err)
	}
	if err := leerJSON(rutaP, &p); err != nil {
		return fmt.Errorf("prueba: %w", err)
	}
	if m.Contenedor == nil {
		return errors.New("la trampa no es de contenedor")
	}
	if imagen != "" {
		m.Contenedor.Imagen = imagen
	}
	if datos == "" {
		d, err := os.MkdirTemp("", "sd-prueba-")
		if err != nil {
			return err
		}
		if !conservar {
			defer os.RemoveAll(d)
		}
		datos = d
	}
	ctx, cancelar := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancelar()
	d := docker.Nuevo(socket)
	// dt: con quien se despliega la trampa. Con sd-motor, a través de él.
	dt := d
	if motorSeguro != "" {
		dt = docker.Nuevo(motorSeguro)
		if a, err := dt.Aislamiento(ctx); err == nil {
			fmt.Println("sd-motor: aislamiento", a["valor"], a["motivo"])
		} else {
			return fmt.Errorf("sd-motor no contesta: %w", err)
		}
	}
	o := despliegue.Opciones{Datos: datos, Escucha: "127.0.0.1", ImagenSonda: os.Getenv("SENSOR_IMAGEN")}
	// Si la trampa trae el bloque red, se despliega como en producción con
	// el modo «IP propia»: red de banco propia, IP fija, sin puertos
	// publicados, y el atacante va a esa misma red y ataca la IP
	// directamente (la IP ES la trampa). Sin bloque red, igual que siempre:
	// puente aislado y puertos en 127.0.0.1.
	if m.Red != nil {
		// Hallazgo 8 de la revisión: el banco usa una subred FIJA con IP
		// fija en un puente sandbox y sin sondeo. Si ESTE anfitrión ya
		// tiene esa subred de verdad (una dirección local suya dentro de
		// ella — p. ej. la LAN de producción del cliente siendo justo
		// 172.31.201.0/24), crear el puente choca con la ruta local: el
		// banco se niega antes de tocar nada.
		if err := subredSinAnfitrion(netip.MustParsePrefix(subredBanco)); err != nil {
			return err
		}
		if err := d.AsegurarRedBanco(ctx, redBanco, netip.MustParsePrefix(subredBanco)); err != nil {
			return fmt.Errorf("la red de banco del modo «IP propia»: %w", err)
		}
		o.RedPropia = &despliegue.RedPropia{
			Puente: redBanco, IPFija: ipTrampaBanco, Rango: netip.MustParsePrefix(subredBanco),
		}
		fmt.Println("modo IP propia: red de banco", redBanco, "con subred", subredBanco)
	}
	trampa := plan.TrampaPlan{ID: "prueba-" + m.ID, Nombre: "Prueba", Manifiesto: m, Parametros: p.Parametros, Mundo: p.Mundo, Marca: p.Marca, Migas: p.Migas, Accesos: p.Accesos}
	// Un sensor por módulo: dos pruebas a la vez no se retiran las trampas.
	sensor := "banco-" + m.ID
	pl := plan.Plan{Sensor: sensor, Trampas: []plan.TrampaPlan{trampa}}
	// La licencia de pago, si se da: se monta en la trampa igual que en un nodo.
	if licenciaRuta != "" {
		b, err := os.ReadFile(licenciaRuta)
		if err != nil {
			return fmt.Errorf("licencia: %w", err)
		}
		pl.Licencia = b
	}
	// Al acabar, la trampa se retira como lo haría el sensor (con su volumen)
	// y la red de banco, si quedó sin contenedores, se desmonta (hallazgo 8:
	// antes quedaba de adorno para siempre en el motor; en abort también).
	defer func() {
		if conservar {
			fmt.Println("trampa conservada; datos en", datos)
			return
		}
		retirar := context.WithoutCancel(ctx)
		_, _ = despliegue.Aplicar(retirar, dt, o, plan.Plan{Sensor: sensor})
		if m.Red == nil {
			return
		}
		if r, err := d.InspeccionarRed(retirar, redBanco); err == nil && len(r.Containers) == 0 {
			if err := d.BorrarRed(retirar, redBanco); err != nil {
				fmt.Fprintln(os.Stderr, "la red de banco", redBanco, "quedó sin desmontar:", err)
			}
		}
	}()

	// Desplegar, esperando a que la imagen esté (la descarga va aparte).
	var donde string
	for i := 0; ; i++ {
		estados, err := despliegue.Aplicar(ctx, dt, o, pl)
		if err != nil {
			return fmt.Errorf("desplegar: %w", err)
		}
		donde = estados[0].Donde
		if !strings.HasPrefix(donde, "error: downloading") && !strings.Contains(donde, "downloading the new image") {
			break
		}
		if i > 120 {
			return errors.New("la imagen no termina de descargarse")
		}
		time.Sleep(time.Second)
	}
	fmt.Println("desplegada:", donde)
	if strings.HasPrefix(donde, "error") {
		return errors.New(donde)
	}
	// Hace de sensor con los accesos cebo: las claves se quedan aquí y la trampa
	// pregunta por su socket (docs/diseno/claves-accesos-cebo.md).
	if p.Accesos != "" {
		dir := despliegue.Registros(o, trampa.ID)
		if accesosLinux == "" {
			srv := accesos.Nuevo(func(t string, n int) { fmt.Println("aviso: tope de preguntas de accesos cebo:", t, n) })
			defer srv.Cerrar()
			srv.Poner(map[string]accesos.Trampa{trampa.ID: {Dir: dir, Claves: p.Accesos}})
		} else {
			id, err := d.Crear(ctx, fmt.Sprintf("sd-banco-accesos-%d", time.Now().UnixNano()), map[string]any{
				"Image": atacante, "User": "root",
				"Entrypoint": []string{"/sd-accesos"}, "Cmd": []string{"-servir-accesos", dir},
				"Env":    []string{"SD_CLAVES=" + p.Accesos},
				"Labels": map[string]string{"sugardaddy.banco": "accesos"},
				"HostConfig": map[string]any{
					"NetworkMode": "none", "LogConfig": docker.RegistrosAcotados(),
					"Binds": []string{accesosLinux + ":/sd-accesos:ro", dir + ":" + dir},
				},
			})
			if err != nil {
				return fmt.Errorf("sensor de accesos: %w", err)
			}
			defer func() { _ = d.Borrar(context.WithoutCancel(ctx), id) }()
			if err := d.Arrancar(ctx, id); err != nil {
				return fmt.Errorf("sensor de accesos: %w", err)
			}
		}
	}
	time.Sleep(time.Duration(max(p.Arranque, 3)) * time.Second)
	// Una pasada: los ataques y, en lo que la trampa apunte desde pos, los
	// eventos esperados. Devuelve hasta dónde leyó.
	pasada := func(pos seguidor.Posicion) (seguidor.Posicion, error) {
		for i, a := range p.Ataques {
			img := a.Imagen
			if img == "atacante" {
				img = atacante
			}
			// Con IP propia el atacante entra en la red de banco, con IP fija:
			// ataca la IP de la trampa de igual a igual, en capa 2 (así se ve
			// el tráfico multidifusión del LLMNR/NBT-NS, que no cruza ningún NAT).
			redAtacante, ipAtacante := "", ""
			if m.Red != nil {
				redAtacante, ipAtacante = redBanco, ipAtacanteBanco
			}
			codigo, err := atacar(ctx, d, img, rellenar(a.Orden, p.Parametros), redAtacante, ipAtacante)
			fmt.Printf("ataque %d: código %d\n", i+1, codigo)
			if err != nil {
				return pos, fmt.Errorf("ataque %d: %w", i+1, err)
			}
			if codigo != 0 && !a.PuedeFallar {
				return pos, fmt.Errorf("el ataque %d ha fallado (código %d)", i+1, codigo)
			}
		}

		// Leer sus registros como el sensor y comprobar lo esperado.
		ruta := filepath.Join(despliegue.Registros(o, trampa.ID), m.Eventos.Fuente.Ruta)
		var vistos []evento.Evento
		fin := time.Now().Add(time.Duration(max(p.Tiempo, 10)) * time.Second)
		for {
			lineas, nueva, aviso, err := seguidor.Seguir(ruta, pos)
			if err != nil {
				return pos, fmt.Errorf("registro: %w", err)
			}
			if aviso != "" {
				fmt.Println("aviso:", aviso)
			}
			pos = nueva
			for _, l := range lineas {
				e, err := adaptador.Adaptar(sensor, trampa, l)
				if errors.Is(err, adaptador.ErrIgnorada) {
					continue
				}
				if err != nil {
					return pos, fmt.Errorf("línea que el adaptador no entiende: %w\n%s", err, l)
				}
				// Sin sensorMinimo, la trampa también llega a sensores 0.12: tienen que entenderla.
				if m.SensorMinimo == "" {
					if err := adaptador.Compatible012(trampa, l); err != nil {
						return pos, fmt.Errorf("un sensor 0.12 no entendería esta línea (%v): pon sensorMinimo: 0.13.0 en el manifiesto o cambia su registro\n%s", err, l)
					}
				}
				vistos = append(vistos, e)
				fmt.Printf("  evento: %-13s %-8s %s:%d usuario=%q conexion=%v %s\n", e.Accion, e.Severidad, e.Origen.IP, e.Origen.Puerto, e.Origen.Usuario, e.ConexionEstablecida, resumen(e.Detalle))
			}
			faltan := faltantes(p.Espera, vistos)
			if len(faltan) == 0 {
				return pos, legiblesPorTodos(ruta)
			}
			if time.Now().After(fin) {
				b, _ := json.Marshal(faltan)
				return pos, fmt.Errorf("faltan eventos: %s", b)
			}
			time.Sleep(time.Second)
		}
	}

	inicio := seguidor.Posicion{}
	if soloCanario && !p.Canario {
		fmt.Println("canario: la consola no la toca sola (se prueba con los pasos de su vía)")
		return nil
	}
	if p.Canario {
		ruta := filepath.Join(despliegue.Registros(o, trampa.ID), m.Eventos.Fuente.Ruta)
		pos, err := probarCanario(ctx, sensor, trampa, o.Escucha, ruta)
		if err != nil || soloCanario {
			return err
		}
		inicio = pos
	}
	pos, err := pasada(inicio)
	if err != nil || !lleno {
		return err
	}
	// Prueba de espacio lleno (lleno.go): con su /tmp lleno de lo viejo, la
	// trampa lo limpia sola y los mismos ataques vuelven a dar sus eventos.
	llenado, err := llenarYRecuperar(ctx, d, sensor, trampa.ID, atacante)
	if err != nil || !llenado {
		return err
	}
	fmt.Println("lleno: segunda pasada, con lo que la trampa haya dejado")
	_, err = pasada(pos)
	return err
}

var hueco = regexp.MustCompile(`\$\{([^}]*)\}`)

func rellenar(orden []string, parametros map[string]any) []string {
	r := make([]string, len(orden))
	for i, o := range orden {
		r[i] = hueco.ReplaceAllStringFunc(o, func(h string) string { return fmt.Sprint(parametros[h[2:len(h)-1]]) })
	}
	return r
}

// atacar corre una orden en un contenedor y devuelve su código de salida.
// Sin red (el banco de siempre): red del anfitrión, para llegar a los
// puertos publicados en 127.0.0.1. Con red (modo «IP propia»): la red de
// banco, con su IP fija, para atacar la IP de la trampa de igual a igual.
func atacar(ctx context.Context, d *docker.Cliente, imagen string, orden []string, red, ip string) (int, error) {
	if err := d.AsegurarImagen(ctx, imagen); err != nil {
		return -1, err
	}
	cfg := map[string]any{
		"Image":  imagen,
		"Cmd":    orden,
		"Labels": map[string]string{"sugardaddy.banco": "ataque"},
		"HostConfig": map[string]any{
			"NetworkMode": "host", "LogConfig": docker.RegistrosAcotados(),
		},
	}
	if red != "" {
		host := cfg["HostConfig"].(map[string]any)
		host["NetworkMode"] = red
		cfg["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{
			red: map[string]any{"IPAMConfig": map[string]string{"IPv4Address": ip}},
		}}
		/*
		 * Los ataques de capa 2 (el arping y la trama cruda) van con
		 * enchufes crudos, como los del atacante real en la VLAN. El
		 * contenedor de herramientas va de fábrica sin privilegios (sin
		 * root, sin capacidades): solo aquí, en el banco del modo «IP
		 * propia», el ATACANTE corre como root y con NET_RAW — lo mínimo
		 * para fingir el ARP de un equipo de la red. Es el banco, no una
		 * trampa: en producción nadie más que las trampas con capturar
		 * recibe NET_RAW del sensor, y ellas lo llevan con su BPF puesto.
		 */
		host["CapAdd"] = []string{"NET_RAW"}
		cfg["User"] = "root"
	}
	id, err := d.Crear(ctx, fmt.Sprintf("sd-banco-ataque-%d", time.Now().UnixNano()), cfg)
	if err != nil {
		return -1, err
	}
	defer func() { _ = d.Borrar(context.WithoutCancel(ctx), id) }()
	if err := d.Arrancar(ctx, id); err != nil {
		return -1, err
	}
	actx, cancelar := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelar()
	codigo, err := d.Esperar(actx, id)
	if codigo != 0 {
		if out, e := d.Salida(ctx, id, 20); e == nil && out != "" {
			fmt.Printf("  salida del ataque:\n%s\n", out)
		}
	}
	return codigo, err
}

// legiblesPorTodos comprueba que el registro y todo lo que el sensor tomaría por
// un rotado suyo (lo que empieza por su nombre) lo puede leer el sensor sin ser su
// dueño: con lectura para otros (0644) o, en la carpeta con setgid que deja sd-motor
// (3777, del sensor), con lectura para el grupo y el grupo de la carpeta (0640; el
// sensor lo lee por el grupo). En un nodo el sensor no es root ni el usuario de la
// trampa: un 0600 o un 0640 de otro grupo ahí deja la trampa sin eventos, y este
// banco, que lee como su dueño, no lo veía (mysql, receptor-balizas y router-upnp
// callados en la 0.32.1).
func legiblesPorTodos(ruta string) error {
	dir, base := filepath.Dir(ruta), filepath.Base(ruta)
	entradas, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	fd, err := os.Stat(dir)
	if err != nil {
		return err
	}
	grupoCarpeta := -1
	if st, ok := fd.Sys().(*syscall.Stat_t); ok && fd.Mode()&os.ModeSetgid != 0 {
		grupoCarpeta = int(st.Gid)
	}
	for _, e := range entradas {
		if !strings.HasPrefix(e.Name(), base) || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if fi.Mode().Perm()&0o004 != 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && fi.Mode().Perm()&0o040 != 0 && int(st.Gid) == grupoCarpeta {
			continue
		}
		return fmt.Errorf("%s tiene permisos %v: el sensor, sin root, no lo puede leer (el registro y lo que empieza por su nombre van 0640 del grupo de su carpeta, con setgid, o 0644)", e.Name(), fi.Mode().Perm())
	}
	return nil
}

func faltantes(espera []Esperado, vistos []evento.Evento) []Esperado {
	var faltan []Esperado
	for _, x := range espera {
		ok := false
		for _, e := range vistos {
			if cumple(x, e) {
				ok = true
				break
			}
		}
		if !ok {
			faltan = append(faltan, x)
		}
	}
	return faltan
}

func cumple(x Esperado, e evento.Evento) bool {
	if x.Accion != "" && e.Accion != x.Accion || x.Severidad != "" && e.Severidad != x.Severidad {
		return false
	}
	if x.Usuario != "" && e.Origen.Usuario != x.Usuario {
		return false
	}
	if x.Conexion != nil && e.ConexionEstablecida != *x.Conexion {
		return false
	}
	for k, v := range x.Detalle {
		if !strings.Contains(fmt.Sprint(e.Detalle[k]), v) {
			return false
		}
	}
	return true
}

func resumen(d map[string]any) string {
	b, _ := json.Marshal(d)
	if len(b) > 160 {
		return string(b[:160]) + "…"
	}
	return string(b)
}
