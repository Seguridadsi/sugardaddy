// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"crypto"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Umbral de dos firmas (docs/diseno/politica-cambios.md, plan de fortificación §6.7).
//
// Una versión que cambia la confianza del nodo (las claves en las que confía), su
// configuración (compose.yml, el Caddyfile o variables nuevas del .env) o una imagen con el
// socket de Docker (el actualizador, que hace de auxiliar, y sensor y sd-motor) no se instala
// con una sola firma: tiene que venir firmada por dos claves de confianza distintas. Una
// imagen con el socket es root en la máquina, y con él se cambia también en qué confía el
// nodo (auditoría 2026-11-27, C01): por eso cuenta como un cambio de confianza.
//
// Las versiones que solo cambian imágenes sin el socket (la consola) siguen valiendo con una.
// Un nodo que confía en una sola clave (los de antes de PUBLICACION_CLAVES) no puede exigir
// dos: se le pide una, y la primera versión que le deje la lista ya entra con las dos de
// siempre.

// FirmasExigidas: las firmas distintas que se piden a una versión con cambios sensibles.
const FirmasExigidas = 2

// candidatasUmbral: las claves que cuentan para el umbral. Todas las de confianza del nodo,
// de cualquier uso, y la de legado: Verificar ya exige que una sea de su edición, y así la
// segunda puede ser la de reserva de otro uso. Si se pierde el Key Vault sin la de legado,
// la de reserva de la edición y la de reserva de «delegaciones» siguen sumando dos, y un
// traspaso de claves sigue siendo posible.
func (c Confianza) candidatasUmbral() []crypto.PublicKey {
	var r []crypto.PublicKey
	if c.Legado != nil {
		r = append(r, c.Legado)
	}
	for _, k := range c.Claves {
		r = append(r, k.Publica)
	}
	return r
}

// FirmantesDistintos: las huellas, sin repetir, de las claves de confianza del nodo que
// firmaron el texto (en `firma` o en `firmas`).
func (c Confianza) FirmantesDistintos(texto, firma string, firmas []Firma) []string {
	var r []string
	sumar := func(h string) {
		if h != "" && !slices.Contains(r, h) {
			r = append(r, h)
		}
	}
	cand := c.candidatasUmbral()
	if firma != "" {
		for _, p := range cand {
			if firmaBuena(p, texto, firma) {
				sumar(Huella(p))
			}
		}
	}
	for i, f := range firmas {
		if i >= 8 {
			break
		}
		for _, p := range cand {
			if Huella(p) == f.Clave && firmaBuena(p, texto, f.Firma) {
				sumar(Huella(p))
			}
		}
	}
	return r
}

// clavesDistintas: cuántas claves distintas cuentan para el umbral.
func (c Confianza) clavesDistintas() int {
	var hs []string
	for _, p := range c.candidatasUmbral() {
		if h := Huella(p); !slices.Contains(hs, h) {
			hs = append(hs, h)
		}
	}
	return len(hs)
}

// ServiciosConSocket: los servicios de la versión cuya imagen corre con el socket de Docker
// (los dos del compose usan la imagen del sensor), con la variable de versiones.env que dice
// cuál corre hoy. El actualizador va aparte (Release.Actualizador, ACTUALIZADOR_IMAGEN).
var ServiciosConSocket = map[string]string{"sensor": "SENSOR_IMAGEN", "sd-motor": "SD_MOTOR_IMAGEN"}

// CambiosDeImagenConSocket: qué imágenes con el socket de Docker cambia la versión frente a
// versiones.env (nil o sin la variable: no se sabe cuál corre, y cuenta como cambio).
func CambiosDeImagenConSocket(r Release, versiones map[string]string) []string {
	var cambios []string
	for _, s := range []string{"sensor", "sd-motor"} {
		img, ok := r.Servicios[s]
		if !ok || img == "" {
			continue
		}
		// sd-motor arranca con SENSOR_IMAGEN en el compose: si coincide con la que ya corre como
		// sensor no cambia nada.
		if img != versiones[ServiciosConSocket[s]] && img != versiones["SENSOR_IMAGEN"] {
			cambios = append(cambios, s+" image")
		}
	}
	if r.Actualizador != "" && r.Actualizador != versiones["ACTUALIZADOR_IMAGEN"] {
		cambios = append(cambios, "updater image")
	}
	return cambios
}

// CambiosSensibles: qué cambia la versión de lo que pide dos firmas, comparado con lo que hay
// en esta máquina. env es el .env de la carpeta; versiones, su versiones.env (las imágenes que
// corren); leer, un fichero de esa carpeta (falso si no está). Vacío: nada sensible.
func CambiosSensibles(r Release, modo string, env, versiones map[string]string, leer func(string) (string, bool)) []string {
	cambios := CambiosDeImagenConSocket(r, versiones)
	conf := r.Nodo
	if modo == ModoSensorRemoto {
		conf = r.SensorRemoto
	}
	if conf != nil {
		nombres := make([]string, 0, len(conf.Ficheros))
		for n := range conf.Ficheros {
			nombres = append(nombres, n)
		}
		slices.Sort(nombres)
		for _, n := range nombres {
			if actual, ok := leer(n); !ok || actual != conf.Ficheros[n] {
				cambios = append(cambios, n)
			}
		}
		if conf.Entorno != nil {
			for k := range conf.Entorno.Nuevas {
				if _, ok := env[k]; !ok {
					cambios = append(cambios, "new .env variables")
					break
				}
			}
		}
	}
	if cambiaRaiz(r, env) {
		cambios = append(cambios, "signing root")
	}
	if c := r.Confianza; c != nil {
		if !mismaLista(c.Claves, env["PUBLICACION_CLAVES"]) {
			cambios = append(cambios, "trusted keys")
		}
		if c.RetirarLegado && strings.TrimSpace(env["PUBLICACION_CLAVE_PUBLICA"]) != "" {
			cambios = append(cambios, "legacy key retirement")
		}
		if strings.TrimSpace(c.Marcas) != "" && !mismaLista(c.Marcas, env["PUBLICACION_MARCAS"]) {
			cambios = append(cambios, "timestamp keys")
		}
		// Las de Community para el paso tras la baja (D3-A): serán en las que confíe el nodo.
		if strings.TrimSpace(c.Community) != "" && !mismaLista(c.Community, env[VariableClavesCommunity]) {
			cambios = append(cambios, "Community keys")
		}
	}
	return cambios
}

// mismaLista: las mismas entradas separadas por comas, sin mirar orden ni espacios.
func mismaLista(a, b string) bool {
	trozos := func(s string) []string {
		var r []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				r = append(r, p)
			}
		}
		slices.Sort(r)
		return slices.Compact(r)
	}
	return slices.Equal(trozos(a), trozos(b))
}

// ComprobarUmbral: nil si la versión puede instalarse con las firmas que trae.
func ComprobarUmbral(c Confianza, r Release, f ReleaseFirmada, cambios []string) error {
	if len(cambios) == 0 {
		return nil
	}
	// Con ancla, las claves que cuentan son las de la raíz que trae la versión.
	c, _, err := c.conRaiz(f)
	if err != nil {
		return err
	}
	exigidas := min(FirmasExigidas, c.clavesDistintas())
	if n := len(c.FirmantesDistintos(f.Release, f.Firma, f.Firmas)); n < exigidas {
		return fmt.Errorf("version %s changes %s and needs signatures from %d different trusted keys; it has %d: not applied",
			r.Version, strings.Join(cambios, ", "), exigidas, n)
	}
	return nil
}

// cambiaRaiz: si la versión pone el ancla de la raíz en un nodo que no la tiene, o trae una
// raíz de otra versión que la que el nodo ya vio. Solo mira la forma: las firmas las comprueban
// Verificar y validarAncla.
func cambiaRaiz(r Release, env map[string]string) bool {
	if strings.TrimSpace(env["PUBLICACION_RAIZ"]) == "" {
		return r.Confianza != nil && strings.TrimSpace(r.Confianza.Raiz) != ""
	}
	if r.Raiz == nil {
		return false
	}
	var x struct {
		Version int64 `json:"version"`
	}
	if json.Unmarshal([]byte(r.Raiz.Raiz), &x) != nil {
		return true
	}
	return strconv.FormatInt(x.Version, 10) != strings.TrimSpace(env["PUBLICACION_RAIZ_VERSION"])
}
