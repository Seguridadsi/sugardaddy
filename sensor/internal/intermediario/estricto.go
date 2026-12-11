package intermediario

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"
)

// Defensas de la frontera sensor → sd-motor halladas en la auditoría del
// 2026-11-26 (ZS-1, ZS-2, ZS-4).
//
// sd-motor lee el JSON en un map y compara las claves con sus mayúsculas exactas;
// Docker lo decodifica con encoding/json, que casa las claves sin distinguir
// mayúsculas y se queda con la última. Si un objeto trae "Options" y "options",
// sd-motor revisaba una y Docker aplicaba la otra. Por eso:
//   - en todo el cuerpo, dos claves del mismo objeto que solo se diferencian en
//     mayúsculas se rechazan (sinClavesAmbiguas);
//   - los objetos anidados que sd-motor entiende tienen su lista cerrada de claves
//     exactas (clavesCerradas): una clave sola en minúsculas tampoco pasa.

// sinClavesAmbiguas recorre el árbol entero.
func sinClavesAmbiguas(v any, donde string) error {
	switch x := v.(type) {
	case map[string]any:
		vistas := make(map[string]string, len(x))
		for k, hijo := range x {
			plegada := plegarClave(k)
			if otra, ok := vistas[plegada]; ok {
				return rechazar("%s has the keys %q and %q, which differ only in case", nombreDe(donde), recortar(otra, 40), recortar(k, 40))
			}
			vistas[plegada] = k
			if err := sinClavesAmbiguas(hijo, donde+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, hijo := range x {
			if err := sinClavesAmbiguas(hijo, fmt.Sprintf("%s[%d]", donde, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// plegarClave deja una clave como la ve el decodificador de encoding/json, que casa las
// claves con bytes.EqualFold (plegado simple de Unicode): además de las mayúsculas, junta
// «s» con «ſ» (U+017F) y «k» con «K» (U+212A). strings.ToLower no junta la «ſ»: «Binds» y
// «Bind\u017f» parecían claves distintas y Docker aplicaba la última.
func plegarClave(k string) string {
	var b strings.Builder
	for _, r := range k {
		menor := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < menor {
				menor = f
			}
		}
		b.WriteRune(menor)
	}
	return b.String()
}

func nombreDe(donde string) string {
	if donde == "" {
		return "the request"
	}
	return strings.TrimPrefix(donde, ".")
}

// clavesCerradas: un objeto (si está) solo puede traer estas claves, exactas.
func clavesCerradas(v any, donde string, permitidas ...string) error {
	if v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return rechazar("%s must be an object", donde)
	}
	for k := range m {
		if !slices.Contains(permitidas, k) {
			return rechazar("%s.%s is not allowed", donde, recortar(k, 40))
		}
	}
	return nil
}

// Lo que una trampa puede pedir de su registro: el controlador json-file o local
// (lo comprueba comun) y, de sus opciones, solo el tamaño y el número de ficheros.
var opcionesRegistro = []string{"max-size", "max-file"}

// anidadosCerrados: RestartPolicy, LogConfig y su Config, y cada enlace de PortBindings.
func anidadosCerrados(h map[string]any) error {
	if err := clavesCerradas(h["RestartPolicy"], "HostConfig.RestartPolicy", "Name", "MaximumRetryCount"); err != nil {
		return err
	}
	if err := clavesCerradas(h["LogConfig"], "HostConfig.LogConfig", "Type", "Config"); err != nil {
		return err
	}
	if lc, ok := h["LogConfig"].(map[string]any); ok {
		if err := clavesCerradas(lc["Config"], "HostConfig.LogConfig.Config", opcionesRegistro...); err != nil {
			return err
		}
		if c, ok := lc["Config"].(map[string]any); ok {
			for k, v := range c {
				if s, ok := v.(string); !ok || len(s) > 16 {
					return rechazar("HostConfig.LogConfig.Config.%s must be a short text", k)
				}
			}
		}
	}
	pb, _ := h["PortBindings"].(map[string]any)
	for k, v := range pb {
		enlaces, _ := v.([]any)
		for _, e := range enlaces {
			if err := clavesCerradas(e, "HostConfig.PortBindings."+recortar(k, 12), "HostIp", "HostPort"); err != nil {
				return err
			}
		}
	}
	return nil
}

// versionMinima: la API más vieja que sd-motor deja pasar, la misma que exige el
// sensor (docker.APIMinima, Docker 20.10). Los daemons anteriores a la 25 aceptan
// hasta la 1.12, y con /v1.23/containers/X/start aplican el HostConfig que venga
// en el cuerpo (privileged, binds…) sin pasar por la creación (ZS-2).
const versionMinima = "1.41"

// versionAdmitida: sin prefijo (el daemon usa la suya, la actual) o con uno
// igual o posterior a versionMinima.
func versionAdmitida(ruta string) error {
	p := prefijoVersion.FindString(ruta)
	if p == "" {
		return nil
	}
	if compararVersion(strings.TrimPrefix(p, "/v"), versionMinima) < 0 {
		return rechazar("API version %s is older than %s", recortar(p[2:], 10), versionMinima)
	}
	return nil
}

func compararVersion(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// sinCuerpo: las acciones sobre un contenedor ya creado (start, stop, kill, wait,
// borrar) no llevan cuerpo. Uno en el start es justo el HostConfig antiguo.
func sinCuerpo(r *http.Request) error {
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return rechazar("%s on a container takes no body", r.Method)
	}
	return nil
}

// Grupos de la máquina con los que una trampa nunca corre: con ellos, un montaje
// que se escape (ZS-1, ZS-3) da el socket de Docker, discos o registros (ZS-4).
// Por nombre y por los números que tienen en Debian y Ubuntu (root 0, adm 4, disk 6,
// kmem 15, sudo 27, shadow 42); el de docker, que cambia de máquina en máquina,
// lo añade gruposDeLaMaquina desde el dueño del socket.
var (
	gruposVetados        = []string{"root", "docker", "disk", "adm", "shadow", "sudo", "wheel", "kmem", "systemd-journal"}
	numerosGruposVetados = []int{0, 4, 6, 15, 27, 42}
	nombreGrupo          = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	numeroGrupo          = regexp.MustCompile(`^[0-9]{1,10}$`)
)

// grupoVetado: la parte del grupo de User ("uid:gid"). Un número se compara por su
// valor (runc lee «00» y «0998» como 0 y 998); lo que no es ni un número ni un
// nombre normal se rechaza también.
func grupoVetado(u string, numeros []string) bool {
	_, g, ok := strings.Cut(strings.TrimSpace(u), ":")
	if !ok {
		return false
	}
	g = strings.TrimSpace(g)
	if numeroGrupo.MatchString(g) {
		n, err := strconv.Atoi(g)
		if err != nil {
			return true
		}
		if slices.Contains(numerosGruposVetados, n) {
			return true
		}
		for _, x := range numeros {
			if m, err := strconv.Atoi(x); err == nil && m == n {
				return true
			}
		}
		return false
	}
	return !nombreGrupo.MatchString(g) || slices.Contains(gruposVetados, g)
}

// gruposDeLaMaquina: el grupo dueño del socket de Docker (el «docker» de esta
// máquina, sea cual sea su número): una trampa con él llega al motor si un
// montaje se le escapa. El grupo del sensor (65532, el que usa el socket de
// sd-motor) no se veta aquí porque tres trampas corren hoy como 65532:65532
// (correo, retencion-web, retencion-ssh); pasarlas a 65534 y vetarlo queda en
// la auditoría del 2026-11-26.
func gruposDeLaMaquina(socketDocker string, grupoMotor int) []string {
	var g []string
	_ = grupoMotor
	if fi, err := os.Stat(socketDocker); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Gid != 0 {
			g = append(g, strconv.FormatUint(uint64(st.Gid), 10))
		}
	}
	return g
}
