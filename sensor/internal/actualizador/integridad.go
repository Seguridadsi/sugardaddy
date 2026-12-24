// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Integridad del nodo (docs/diseno/auditoria-inmutable.md, «integridad.desviacion»):
// cada pocos minutos, el actualizador compara la máquina con la versión firmada que
// tiene instalada (firmado/version.json) y le cuenta a la consola lo que no casa. La
// consola lo apunta en su auditoría y de ahí sale al SIEM del cliente como crítico.
//
// Lo que mira, solo si puede compararlo con algo firmado:
//
//   - los ficheros de la configuración firmada (compose.yml, Caddyfile), si esa
//     configuración es la aplicada (SUGARDADDY_CONFIGURACION en versiones.env);
//   - versiones.env: las imágenes de cada servicio, las de la versión;
//   - el .env: PUBLICACION_CLAVES igual a la de la versión (una clave de más sería
//     una puerta para firmar versiones falsas) y que no aparezcan ni desaparezcan
//     variables desde la última versión aplicada (sus nombres, nunca sus valores);
//   - los contenedores en marcha de cada servicio: la imagen que piden y la que
//     corren de verdad (su id) tienen que ser las de la versión.
//
// Nunca toca nada: solo mira y cuenta. Si la máquina no tiene versión firmada (una
// instalación de antes de la 0.25 que aún no la ha recibido), no hay con qué
// comparar y no dice nada.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// Desviacion es algo de la máquina que no casa con la versión firmada.
type Desviacion struct {
	Tipo    string `json:"tipo"` // firma, fichero, versiones, env, imagen
	Detalle string `json:"detalle"`
}

// motorIntegridad es lo que necesita de Docker (docker.Cliente lo cumple).
type motorIntegridad interface {
	ListarConEtiqueta(ctx context.Context, etiqueta string) ([]docker.Contenedor, error)
	Inspeccionar(ctx context.Context, id string) (map[string]any, error)
	InspeccionarImagen(ctx context.Context, ref string) (map[string]any, error)
}

// FicheroBaseEnv guarda los nombres de las variables del .env de la última versión
// aplicada, para ver si luego aparece o desaparece alguna.
const FicheroBaseEnv = ".integridad-env.json"

// gestionadasEnv son variables que el propio actualizador pone o quita fuera de una
// versión: CA_NODO (ca.go) y CA_SENSORES (ca_sensores.go, la raíz de la CA de los
// sensores remotos que le da la consola). No cuentan como desviación por aparecer o
// desaparecer; CA_SENSORES, además, tiene que ser siempre un certificado de CA válido
// (así nadie mete ahí otra cosa).
// NOMBRE_PUBLICO (nombrepublico.go) lo pone o quita igual.
var gestionadasEnv = []string{"CA_NODO", "CA_SENSORES", VariableNombrePublico}

// Integridad compara la máquina del nodo con su versión firmada y lo cuenta.
type Integridad struct {
	Docker    motorIntegridad
	Local     string // la carpeta del nodo, montada en este contenedor
	Confianza Confianza
	Edicion   string
	Consola   string
	Token     string
	HTTP      *http.Client
	Cada      time.Duration // 10 minutos si no se dice
	Log       func(m string, args ...any)

	ultima time.Time
}

type baseEnv struct {
	Version string   `json:"version"`
	Huella  string   `json:"huella"` // de versiones.env: cambia con cada versión aplicada
	Claves  []string `json:"claves"`
	// Huellas (sha256) de los VALORES de las variables que anclan la confianza, de la última
	// versión aplicada: cambiar la clave de legado, el ancla de la raíz o las claves de las
	// marcas a mano sería una puerta para firmar versiones falsas, y no cambia ningún nombre.
	Anclas map[string]string `json:"anclas,omitempty"`
}

// variablesAncla son las variables del .env cuyo valor decide en qué claves confía el nodo y
// que no lleva la versión firmada tal cual (PUBLICACION_CLAVES sí: se compara con ella).
// PUBLICACION_CLAVES_COMMUNITY queda fuera: la mueve el paso tras la baja (baja.go).
var variablesAncla = []string{"PUBLICACION_CLAVE_PUBLICA", "PUBLICACION_RAIZ", "PUBLICACION_MARCAS"}

func huellasAncla(env map[string]string) map[string]string {
	m := map[string]string{}
	for _, k := range variablesAncla {
		h := sha256.Sum256([]byte(strings.TrimSpace(env[k])))
		m[k] = fmt.Sprintf("%x", h)
	}
	return m
}

// anclasDeLaRaiz: lo que una raíz firmada deja en el .env de un nodo con ancla (la misma cuenta
// que aplicarRaiz). Vacío si la versión no trae raíz o el nodo no tiene ancla.
func anclasDeLaRaiz(r Release, env map[string]string, edicion string) map[string]string {
	if r.Raiz == nil || strings.TrimSpace(env["PUBLICACION_RAIZ"]) == "" {
		return nil
	}
	var raiz Raiz
	if json.Unmarshal([]byte(r.Raiz.Raiz), &raiz) != nil {
		return nil
	}
	v := variablesDeRaiz(raiz, edicion)
	m := map[string]string{}
	for _, k := range []string{"PUBLICACION_RAIZ", "PUBLICACION_CLAVE_PUBLICA", "PUBLICACION_MARCAS"} {
		if x, ok := v[k]; ok {
			m[k] = x
		}
	}
	return m
}

// Vuelta comprueba si toca y, si ha podido comparar, se lo cuenta a la consola.
func (i *Integridad) Vuelta(ctx context.Context) error {
	cada := i.Cada
	if cada == 0 {
		cada = 10 * time.Minute
	}
	if time.Since(i.ultima) < cada {
		return nil
	}
	i.ultima = time.Now()
	version, ds, ok := i.Comprobar(ctx)
	if !ok {
		return nil
	}
	if len(ds) > 0 && i.Log != nil {
		i.Log("the node does not match its signed version", "version", version, "desviaciones", len(ds))
	}
	return i.informar(ctx, version, ds)
}

// Comprobar devuelve la versión comparada y lo que no casa. ok es false si no hay
// con qué comparar.
func (i *Integridad) Comprobar(ctx context.Context) (version string, ds []Desviacion, ok bool) {
	b, err := leerFicheroNormal(filepath.Join(i.Local, FicheroFirmada), topeFicheroEstado)
	if err != nil {
		return "", nil, false
	}
	var f ReleaseFirmada
	if err := json.Unmarshal(b, &f); err != nil {
		return "", []Desviacion{{"firma", "the signed version on the machine cannot be read"}}, true
	}
	r, err := VerificarEnNodo(i.Confianza, i.Edicion, f)
	if err != nil {
		return "", []Desviacion{{"firma", "the signed version on the machine does not verify: " + err.Error()}}, true
	}
	versiones := filepath.Join(i.Local, "versiones.env")
	inst := VersionInstalada(versiones)
	if inst != r.Version {
		// Otra versión instalada (una solo de imágenes no deja la suya): no hay con qué comparar.
		return inst, nil, false
	}

	ds = append(ds, i.ficheros(r, versiones)...)
	ds = append(ds, i.versiones(r, versiones)...)
	ds = append(ds, i.entorno(r, versiones)...)
	ds = append(ds, i.imagenes(ctx, r)...)
	return r.Version, ds, true
}

func (i *Integridad) ficheros(r Release, versiones string) []Desviacion {
	if r.Nodo == nil || ConfiguracionAplicada(versiones) != r.Version {
		return nil
	}
	var ds []Desviacion
	nombres := make([]string, 0, len(r.Nodo.Ficheros))
	for n := range r.Nodo.Ficheros {
		nombres = append(nombres, n)
	}
	sort.Strings(nombres)
	for _, n := range nombres {
		actual, err := os.ReadFile(filepath.Join(i.Local, n))
		switch {
		case errors.Is(err, os.ErrNotExist):
			ds = append(ds, Desviacion{"fichero", n + " is missing"})
		case err != nil:
			ds = append(ds, Desviacion{"fichero", n + " cannot be read: " + err.Error()})
		case string(actual) != r.Nodo.Ficheros[n]:
			ds = append(ds, Desviacion{"fichero", n + " differs from the signed version"})
		}
	}
	return ds
}

func (i *Integridad) versiones(r Release, versiones string) []Desviacion {
	env, err := LeerEnv(versiones)
	if err != nil {
		return []Desviacion{{"versiones", "versiones.env cannot be read"}}
	}
	var ds []Desviacion
	for _, s := range serviciosOrdenados(r) {
		k := strings.ToUpper(strings.ReplaceAll(s, "-", "_")) + "_IMAGEN"
		// sd-motor corre con SENSOR_IMAGEN (es la imagen del sensor): su línea no la lee
		// compose y los instaladores no la escriben. Solo cuenta si está y no cuadra.
		if _, hay := env[k]; s == "sd-motor" && !hay {
			continue
		}
		if env[k] != r.Servicios[s] {
			ds = append(ds, Desviacion{"versiones", fmt.Sprintf("%s in versiones.env is not the image of the signed version", k)})
		}
	}
	if r.Actualizador != "" && env["ACTUALIZADOR_IMAGEN"] != "" && env["ACTUALIZADOR_IMAGEN"] != r.Actualizador {
		ds = append(ds, Desviacion{"versiones", "ACTUALIZADOR_IMAGEN in versiones.env is not the image of the signed version"})
	}
	return ds
}

func (i *Integridad) entorno(r Release, versiones string) []Desviacion {
	env, err := LeerEnv(filepath.Join(i.Local, ".env"))
	if err != nil {
		return []Desviacion{{"env", ".env cannot be read"}}
	}
	var ds []Desviacion
	if r.Confianza != nil && strings.TrimSpace(env["PUBLICACION_CLAVES"]) != strings.TrimSpace(r.Confianza.Claves) {
		ds = append(ds, Desviacion{"env", "PUBLICACION_CLAVES in .env is not the list of the signed version"})
	}
	// Con raíz, cada ancla es la que dice la raíz firmada de la versión, sea cual sea el momento.
	for k, esperado := range anclasDeLaRaiz(r, env, i.Edicion) {
		if strings.TrimSpace(env[k]) != esperado {
			ds = append(ds, Desviacion{"env", k + " in .env is not the one of the signed root of the version"})
		}
	}
	if v := strings.TrimSpace(env["CA_SENSORES"]); v != "" {
		if der, err := base64.StdEncoding.DecodeString(v); err != nil {
			ds = append(ds, Desviacion{"env", "CA_SENSORES in .env is not a CA certificate"})
		} else if _, err := RaizSensoresDER(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))); err != nil {
			ds = append(ds, Desviacion{"env", "CA_SENSORES in .env is not a CA certificate"})
		}
	}
	claves := make([]string, 0, len(env))
	for k := range env {
		if !slices.Contains(gestionadasEnv, k) {
			claves = append(claves, k)
		}
	}
	sort.Strings(claves)
	huella := huellaFichero(versiones)
	ruta := filepath.Join(i.Local, FicheroBaseEnv)
	var base baseEnv
	b, err := leerFicheroNormal(ruta, topeFicheroEstado)
	anclas := huellasAncla(env)
	if err != nil || json.Unmarshal(b, &base) != nil || base.Version != r.Version || base.Huella != huella || base.Anclas == nil {
		// Primera vez, o una versión recién aplicada (que puede traer variables nuevas):
		// lo de ahora es la referencia.
		nb, _ := json.Marshal(baseEnv{Version: r.Version, Huella: huella, Claves: claves, Anclas: anclas})
		_ = escribirAtomico(ruta, nb, 0o600)
		return ds
	}
	for _, k := range variablesAncla {
		if base.Anclas[k] != anclas[k] {
			ds = append(ds, Desviacion{"env", k + " in .env changed since the last version was applied"})
		}
	}
	var nuevas, quitadas []string
	for _, k := range claves {
		if !slices.Contains(base.Claves, k) {
			nuevas = append(nuevas, k)
		}
	}
	for _, k := range base.Claves {
		if !slices.Contains(claves, k) {
			quitadas = append(quitadas, k)
		}
	}
	if len(nuevas) > 0 {
		ds = append(ds, Desviacion{"env", "variables added to .env since the last version: " + strings.Join(nuevas, ", ")})
	}
	if len(quitadas) > 0 {
		ds = append(ds, Desviacion{"env", "variables removed from .env since the last version: " + strings.Join(quitadas, ", ")})
	}
	return ds
}

func (i *Integridad) imagenes(ctx context.Context, r Release) []Desviacion {
	if i.Docker == nil {
		return nil
	}
	var ds []Desviacion
	for _, s := range serviciosOrdenados(r) {
		lista, err := i.Docker.ListarConEtiqueta(ctx, EtiquetaServicio+"="+s)
		if err != nil {
			continue
		}
		var esperada string
		for _, c := range lista {
			if c.State != "running" {
				continue
			}
			inspeccion, err := i.Docker.Inspeccionar(ctx, c.ID)
			if err != nil {
				continue
			}
			config, _ := inspeccion["Config"].(map[string]any)
			if fmt.Sprint(config["Image"]) != r.Servicios[s] {
				ds = append(ds, Desviacion{"imagen", fmt.Sprintf("service %s runs an image that is not the one of the signed version", s)})
				continue
			}
			if esperada == "" {
				img, err := i.Docker.InspeccionarImagen(ctx, r.Servicios[s])
				if err != nil {
					ds = append(ds, Desviacion{"imagen", fmt.Sprintf("the image of service %s is not on the machine", s)})
					continue
				}
				esperada = fmt.Sprint(img["Id"])
			}
			if fmt.Sprint(inspeccion["Image"]) != esperada {
				ds = append(ds, Desviacion{"imagen", fmt.Sprintf("service %s runs an image whose content is not the one of the signed version", s)})
			}
		}
	}
	return ds
}

func serviciosOrdenados(r Release) []string {
	s := make([]string, 0, len(r.Servicios))
	for k := range r.Servicios {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

func huellaFichero(ruta string) string {
	b, err := leerFicheroNormal(ruta, topeFicheroEstado)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (i *Integridad) informar(ctx context.Context, version string, ds []Desviacion) error {
	if ds == nil {
		ds = []Desviacion{}
	}
	b, _ := json.Marshal(map[string]any{"version": version, "desviaciones": ds})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, i.Consola+"/api/actualizador/integridad", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+i.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := i.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// Una consola anterior no tiene la ruta: no es un error del nodo.
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("consola: %s", resp.Status)
	}
	return nil
}
