// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// La línea base de la máquina virtual (docs/diseno/cortafuegos-anfitrion.md, «La línea
// base, por el mismo camino»): el endurecimiento y los guiones que la imagen lleva en
// despliegue/appliance/raiz*. Viaja dentro de la imagen firmada del actualizador
// (lineabase/, que genera herramientas/fijar-linea-base.sh) y el auxiliar «anfitrion» la
// pone en los appliances ya desplegados, para que lo que cambie en una imagen nueva no se
// quede solo en las altas nuevas.
//
// Lleva un número que sube con cada cambio. Una máquina solo recibe una línea base con
// número mayor que la suya: la de su imagen (LINEA_BASE en appliance.env; las de antes
// de tenerlo cuentan como 0) o la última que aplicó. Así un nodo con una versión vieja
// nunca deja una imagen nueva como estaba antes.

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed all:lineabase
var lineaBaseFS embed.FS

// GuionLineaBase es el guion que pone la línea base en el appliance. Lo escribe el
// auxiliar, así que llega también a las ya desplegadas.
//
//go:embed scripts/actualizar-linea-base
var GuionLineaBase []byte

const (
	rutaGuionLineaBase   = CarpetaBinarios + "/actualizar-linea-base"
	rutaEstadoLineaBase  = "/var/lib/sugardaddy/linea-base.json"
	rutaOrigenLineaBase  = "/var/lib/sugardaddy/linea-base"
	UnidadLineaBase      = "sugardaddy-linea-base"
	LineaBaseAplicada    = "aplicada"
	applianceMinimoLinea = "0.4.0"
)

// FicheroLineaBase es un fichero de la línea base: dónde va, con qué modo y de qué capa sale.
type FicheroLineaBase struct {
	Ruta string
	Modo os.FileMode
	Capa string
}

// LineaBase es lo que lleva esta versión del actualizador.
type LineaBase struct {
	Numero   int
	Huella   string
	Ficheros map[string][]FicheroLineaBase // por plataforma: hipervisor, azure, aws
}

var (
	cabeceraLineaBase = regexp.MustCompile(`^linea-base ([1-9][0-9]{0,5}) ([0-9a-f]{64})$`)
	rutaLineaBase     = regexp.MustCompile(`^/(etc|usr/local|usr/share/pam-configs)/[A-Za-z0-9@._/-]+$`)
	capaLineaBase     = regexp.MustCompile(`^raiz(-nube|-azure|-aws)?$`)
)

// LeerLineaBase lee el manifiesto que lleva la imagen.
func LeerLineaBase() (LineaBase, error) {
	b, err := lineaBaseFS.ReadFile("lineabase/MANIFIESTO")
	if err != nil {
		return LineaBase{}, err
	}
	return leerManifiestoLineaBase(b)
}

func leerManifiestoLineaBase(b []byte) (LineaBase, error) {
	lb := LineaBase{Ficheros: map[string][]FicheroLineaBase{}}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 0; sc.Scan(); n++ {
		l := sc.Text()
		if n == 0 {
			m := cabeceraLineaBase.FindStringSubmatch(l)
			if m == nil {
				return LineaBase{}, errors.New("malformed baseline manifest header")
			}
			lb.Numero, _ = strconv.Atoi(m[1])
			lb.Huella = m[2]
			continue
		}
		c := strings.Split(l, " ")
		if len(c) != 4 {
			return LineaBase{}, fmt.Errorf("malformed baseline manifest line %d", n+1)
		}
		modo, err := strconv.ParseUint(c[1], 8, 32)
		if err != nil || len(c[1]) != 4 || modo&^0o755 != 0 || !capaLineaBase.MatchString(c[2]) ||
			!rutaLineaBase.MatchString(c[3]) || strings.Contains(c[3], "..") || filepath.Clean(c[3]) != c[3] {
			return LineaBase{}, fmt.Errorf("malformed baseline manifest line %d", n+1)
		}
		if c[0] != "hipervisor" && c[0] != "azure" && c[0] != "aws" {
			return LineaBase{}, fmt.Errorf("unknown platform in baseline manifest line %d", n+1)
		}
		lb.Ficheros[c[0]] = append(lb.Ficheros[c[0]], FicheroLineaBase{Ruta: c[3], Modo: os.FileMode(modo), Capa: c[2]})
	}
	if lb.Numero == 0 || len(lb.Ficheros["hipervisor"]) == 0 {
		return LineaBase{}, errors.New("empty baseline manifest")
	}
	return lb, nil
}

// contenido devuelve el fichero tal como va en la imagen.
func (f FicheroLineaBase) contenido() ([]byte, error) {
	return lineaBaseFS.ReadFile("lineabase/ficheros/" + f.Capa + f.Ruta)
}

type estadoLineaBase struct {
	Estado  string `json:"estado"`
	Numero  int    `json:"numero"`
	Detalle string `json:"detalle"`
	Cuando  string `json:"cuando"`
}

// lineaBase pone la línea base de esta versión si la máquina es un appliance y va por
// detrás. Mientras Docker o gVisor se actualizan, espera: reinician Docker, y con él a
// quien mira. Devuelve el número que tiene la máquina, el estado y el detalle.
func (m Maquina) lineaBase(appliance bool, lb LineaBase, errLB error, ocupada bool) (numero int, estado, detalle string) {
	if !appliance {
		return 0, PiezaNoAplica, "the operating system of this machine is managed by its owner"
	}
	env, _ := LeerEnv(m.ruta(rutaApplianceEnv))
	numero, _ = strconv.Atoi(env["LINEA_BASE"])
	var antes estadoLineaBase
	if b, err := os.ReadFile(m.ruta(rutaEstadoLineaBase)); err == nil && json.Unmarshal(b, &antes) == nil &&
		antes.Estado == LineaBaseAplicada && antes.Numero > numero {
		numero = antes.Numero
	}
	plataforma := env["PLATAFORMA"]
	if plataforma == "" {
		plataforma = "hipervisor"
	}
	switch {
	case errLB != nil:
		return numero, PiezaFallo, "this version carries no usable baseline: " + errLB.Error()
	case numero >= lb.Numero:
		return numero, "al-dia", ""
	case CompararVersiones(env["APPLIANCE_VERSION"], applianceMinimoLinea) < 0:
		return numero, PiezaNoAplica, "this appliance image (" + env["APPLIANCE_VERSION"] + ") is older than " + applianceMinimoLinea + ": reinstall from a current image"
	case len(lb.Ficheros[plataforma]) == 0:
		return numero, PiezaNoAplica, "this version carries no baseline for platform " + recortarTexto(plataforma, 20)
	case !m.Hay("systemd-run"):
		return numero, PiezaFallo, "systemd-run is not available"
	case ocupada:
		return numero, "espera", "waiting for the Docker or gVisor update to finish"
	}
	if out, _ := m.Ejecutar("systemctl", "is-active", UnidadLineaBase); strings.TrimSpace(string(out)) == "activating" || strings.TrimSpace(string(out)) == "active" {
		return numero, "en-marcha", "the baseline update is running"
	}
	if antes.Estado == PiezaFallo {
		ahora := time.Now
		if m.Ahora != nil {
			ahora = m.Ahora
		}
		if t, err := time.Parse(time.RFC3339, antes.Cuando); err == nil && ahora().Sub(t) < ReintentoDockerFallo {
			return numero, "espera", "the last baseline update failed (" + recortarTexto(antes.Detalle, 200) + "); retrying after " + t.Add(ReintentoDockerFallo).UTC().Format(time.RFC3339)
		}
	}
	// Los ficheros de esta plataforma, a una carpeta solo de root que AIDE no mira.
	origen := m.ruta(rutaOrigenLineaBase)
	if err := os.RemoveAll(origen); err != nil {
		return numero, PiezaFallo, "baseline files: " + err.Error()
	}
	var lista strings.Builder
	for _, f := range lb.Ficheros[plataforma] {
		b, err := f.contenido()
		if err != nil {
			return numero, PiezaFallo, "baseline files: " + err.Error()
		}
		d := filepath.Join(origen, "ficheros", f.Ruta)
		if err := os.MkdirAll(filepath.Dir(d), 0o700); err != nil {
			return numero, PiezaFallo, "baseline files: " + err.Error()
		}
		if err := os.WriteFile(d, b, 0o600); err != nil {
			return numero, PiezaFallo, "baseline files: " + err.Error()
		}
		fmt.Fprintf(&lista, "%04o %s\n", f.Modo, f.Ruta)
	}
	if err := os.WriteFile(filepath.Join(origen, "lista"), []byte(lista.String()), 0o600); err != nil {
		return numero, PiezaFallo, "baseline files: " + err.Error()
	}
	_ = os.Chmod(origen, 0o700)
	if _, err := m.escribirSiCambia(rutaGuionLineaBase, GuionLineaBase, 0o755); err != nil {
		return numero, PiezaFallo, "update script: " + err.Error()
	}
	args := []string{"--unit=" + UnidadLineaBase, "--collect", "--property=Type=oneshot", "--description=Sugardaddy: bring the appliance baseline to the signed version", rutaGuionLineaBase, strconv.Itoa(lb.Numero)}
	if out, err := m.Ejecutar("systemd-run", args...); err != nil {
		return numero, PiezaFallo, "systemd-run: " + err.Error() + " " + recortarSalida(out)
	}
	return numero, "lanzada", fmt.Sprintf("bringing the appliance baseline from %d to %d", numero, lb.Numero)
}

func recortarTexto(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
