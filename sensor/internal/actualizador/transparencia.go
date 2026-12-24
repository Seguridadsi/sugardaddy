// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// El registro de transparencia (docs/diseno/firmas-raiz.md §4): gemelo de
// paquetes/canal/src/transparencia.ts. Un registro solo de añadir, público y estático
// (transparencia/registro.jsonl en el repo público), con su raíz de Merkle (RFC 6962) firmada
// dentro de la marca de tiempo. El actualizador no instala una versión que no esté en él.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type CabezaRegistro struct {
	Tamano int64  `json:"tamano"`
	Raiz   string `json:"raiz"`
}

type PruebaRegistro struct {
	Entrada string   `json:"entrada"`
	Indice  int64    `json:"indice"`
	Tamano  int64    `json:"tamano"`
	Ruta    []string `json:"ruta"`
}

type EntradaRegistro struct {
	N        int64  `json:"n"`
	Tipo     string `json:"tipo"`
	Huella   string `json:"huella"`
	Clave    string `json:"clave"`
	Etiqueta string `json:"etiqueta,omitempty"`
	Cuando   string `json:"cuando"`
}

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

const maxRuta = 64

func hojaDe(linea string) []byte {
	h := sha256.Sum256(append([]byte{0}, linea...))
	return h[:]
}

func nodoMerkle(a, b []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

// Incluida comprueba una ruta de auditoría (RFC 9162 §2.1.3.2).
func Incluida(hoja []byte, indice, tamano int64, ruta [][]byte, raiz []byte) bool {
	if indice < 0 || indice >= tamano {
		return false
	}
	fn, sn := indice, tamano-1
	r := hoja
	for _, p := range ruta {
		if sn == 0 {
			return false
		}
		if fn%2 == 1 || fn == sn {
			r = nodoMerkle(p, r)
			for fn%2 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodoMerkle(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, raiz)
}

// RaizDe es el MTH de RFC 6962 de unas líneas (para las pruebas y para quien vigila el registro).
func RaizDe(lineas []string) []byte {
	hojas := make([][]byte, len(lineas))
	for i, l := range lineas {
		hojas[i] = hojaDe(l)
	}
	return raizHojas(hojas)
}

func raizHojas(h [][]byte) []byte {
	switch len(h) {
	case 0:
		v := sha256.Sum256(nil)
		return v[:]
	case 1:
		return h[0]
	}
	k := 1
	for k*2 < len(h) {
		k *= 2
	}
	return nodoMerkle(raizHojas(h[:k]), raizHojas(h[k:]))
}

func (c CabezaRegistro) valida() bool { return c.Tamano >= 0 && hex64.MatchString(c.Raiz) }

func (p PruebaRegistro) entrada() (EntradaRegistro, error) {
	var e EntradaRegistro
	if len(p.Entrada) > 1024 || len(p.Ruta) > maxRuta {
		return e, errors.New("malformed inclusion proof")
	}
	for _, h := range p.Ruta {
		if !hex64.MatchString(h) {
			return e, errors.New("malformed inclusion proof")
		}
	}
	if err := json.Unmarshal([]byte(p.Entrada), &e); err != nil {
		return e, errors.New("the log entry is not JSON")
	}
	switch e.Tipo {
	case "version", "licencia", "delegacion", "catalogo-partner":
	default:
		return e, errors.New("unknown log entry type")
	}
	if !hex64.MatchString(e.Huella) || !hex16.MatchString(e.Clave) || len(e.Etiqueta) > 80 {
		return e, errors.New("malformed log entry")
	}
	if _, err := time.Parse(time.RFC3339, e.Cuando); err != nil {
		return e, errors.New("malformed log entry date")
	}
	return e, nil
}

// VersionEnRegistro: la entrada de la prueba es la de esta versión (el texto firmado) y su
// ruta lleva a la raíz de la cabeza.
func VersionEnRegistro(textoVersion string, c CabezaRegistro, p PruebaRegistro) bool {
	return DocumentoEnRegistro(TipoVersion, textoVersion, c, p)
}

// Los tipos de entrada del registro.
const (
	TipoVersion         = "version"
	TipoLicencia        = "licencia"
	TipoDelegacion      = "delegacion"
	TipoCatalogoPartner = "catalogo-partner"
)

// DocumentoEnRegistro: la entrada de la prueba es la de este documento firmado (su tipo y la
// huella del texto que cubre la firma) y su ruta lleva a la raíz de la cabeza.
func DocumentoEnRegistro(tipo, texto string, c CabezaRegistro, p PruebaRegistro) bool {
	if !c.valida() || p.Tamano != c.Tamano {
		return false
	}
	e, err := p.entrada()
	if err != nil || e.Tipo != tipo || e.N != p.Indice {
		return false
	}
	h := sha256.Sum256([]byte(texto))
	if e.Huella != hex.EncodeToString(h[:]) {
		return false
	}
	ruta := make([][]byte, len(p.Ruta))
	for i, x := range p.Ruta {
		ruta[i], _ = hex.DecodeString(x)
	}
	raiz, _ := hex.DecodeString(c.Raiz)
	return Incluida(hojaDe(p.Entrada), p.Indice, p.Tamano, ruta, raiz)
}

// Lo que sale de mirar si una versión está en el registro.
const (
	RegistroSinRegistro = "sin-registro" // aún no hay registro: solo los documentos (registro_documentos.go)
	RegistroIncluida    = "incluida"     // está: se instala
	RegistroAusente     = "ausente"      // la copia pública responde y no está: no se instala
	RegistroSinPrueba   = "sin-prueba"   // no se ha podido saber (sin red): según REGISTRO_EXIGIR
)

// ExigirRegistro dice si una versión sin prueba (no se ha podido mirar) espera: lo que diga
// REGISTRO_EXIGIR ("1" o "0") y, sin ella, sí en Cloud y no en Community (aud. 26-nov ZT-8).
func ExigirRegistro(valor, edicion string) bool {
	switch strings.TrimSpace(valor) {
	case "1":
		return true
	case "0":
		return false
	}
	return edicion == "cloud"
}

// DecidirRegistro dice si se instala una versión según lo que salió del registro y si se
// avisa. Lo ausente nunca. Lo que no se ha podido mirar, si no se exige o hasta graciaHasta
// (la gracia firmada en la marca, ver GraciaRegistroHasta), con aviso.
func DecidirRegistro(estado string, exigir bool, graciaHasta, ahora time.Time) (instalar, avisar bool) {
	switch estado {
	case RegistroAusente:
		return false, true
	case RegistroSinPrueba:
		return !exigir || ahora.Before(graciaHasta), true
	}
	return true, false
}

// GraciaRegistroHasta es hasta cuándo vale la gracia de la última versión mirada: la de la
// marca cuya cabeza contaba, solo si la prueba no se pudo bajar (copia pública sin red). Sin
// marca con cabeza o con cabezas incoherentes, ninguna (cero).
func (v *Vigia) GraciaRegistroHasta() time.Time { return v.regGracia }

// ComprobarRegistro mira si la versión (su texto firmado) está en el registro. La cabeza que
// cuenta es la de la marca de la copia estática si se ha podido bajar; la del panel o la
// guardada solo si no: así un panel tomado no puede enseñar un registro distinto a quien
// llega a la copia pública. La prueba sale de la propia marca (la de la última versión) o de
// <copia estática>/pruebas/<huella>.json.
func (v *Vigia) ComprobarRegistro(ctx context.Context, edicion, textoVersion string, ahora time.Time) (string, string) {
	h := sha256.Sum256([]byte(textoVersion))
	huella := hex.EncodeToString(h[:])
	// La misma versión, mirada hace poco y sin éxito: no se vuelve a preguntar en cada vuelta
	// de 30 s (miles de nodos contra la copia pública).
	if v.regHuella == huella && v.regEstado != RegistroIncluida && ahora.Sub(v.regCuando) < 10*time.Minute {
		return v.regEstado, v.regDetalle
	}
	v.regGracia = time.Time{}
	estado, detalle := v.comprobarRegistro(ctx, edicion, textoVersion, huella, ahora)
	v.regHuella, v.regEstado, v.regDetalle, v.regCuando = huella, estado, detalle, ahora
	return estado, detalle
}

func (v *Vigia) comprobarRegistro(ctx context.Context, edicion, textoVersion, huella string, ahora time.Time) (string, string) {
	m := v.marcaDelRegistro(ctx, ahora)
	if m == nil || m.Marca.Registro == nil {
		// Sin ninguna marca con cabeza (nodo nuevo sin la copia pública, o solo una del panel sin
		// cabeza): no se ha podido comprobar, no «aún no hay registro». Con REGISTRO_EXIGIR=1 no
		// se instala, y si no, se instala avisando (C17, auditoría 2026-11-27). El registro ya
		// existe: «sin-registro» lo podía provocar quien controla el panel o la consola.
		v.registro = "could not check the transparency log: no timestamp with a log head is known on this node"
		return RegistroSinPrueba, v.registro
	}
	if v.incoherencia != "" {
		// Las marcas firmadas no pueden ser del mismo registro: no se da por comprobada.
		v.registro = "could not check the transparency log: " + v.incoherencia
		return RegistroSinPrueba, v.registro
	}
	if u, ok := m.Marca.Ultimas[edicion]; ok && u.Prueba != nil && VersionEnRegistro(textoVersion, *m.Marca.Registro, *u.Prueba) {
		v.registro = ""
		return RegistroIncluida, ""
	}
	estado, motivo := v.buscarPrueba(ctx, TipoVersion, textoVersion, huella, m)
	switch estado {
	case RegistroIncluida:
		v.registro = ""
		return estado, ""
	case RegistroAusente:
		v.registro = "a version offered to this node (" + huella[:16] + ") is not in the public transparency log: it was not installed"
	default:
		v.registro = "could not check the transparency log: " + motivo
		if e, _, err := m.Marca.fechas(); err == nil {
			v.regGracia = e.Add(time.Duration(m.Marca.GraciaRegistroHoras) * time.Hour)
		}
	}
	return estado, v.registro
}

// marcaDelRegistro es la marca cuya cabeza cuenta: la de la copia estática, bajada hace menos
// de 10 minutos si se puede; si no, la más nueva que se tenga (del panel o guardada).
func (v *Vigia) marcaDelRegistro(ctx context.Context, ahora time.Time) *MarcaVista {
	if v.estatica == nil || ahora.Sub(v.estaticaVista) > 10*time.Minute {
		_, _ = v.Vuelta(ctx, ahora)
	}
	if v.estatica != nil {
		return v.estatica
	}
	return v.actual
}

// buscarPrueba baja <copia estática>/pruebas/<huella>.json y la comprueba contra la cabeza de
// m. «ausente» solo si la copia estática responde que no está y la cabeza es suya: con la del
// panel, la copia pública puede ir por detrás.
func (v *Vigia) buscarPrueba(ctx context.Context, tipo, texto, huella string, m *MarcaVista) (string, string) {
	cabeza := *m.Marca.Registro
	if v.Estatica == "" || v.Fuera == nil {
		return RegistroSinPrueba, "no public copy of the transparency log is configured"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.Estatica+"/pruebas/"+huella+".json", nil)
	if err != nil {
		return RegistroSinPrueba, err.Error()
	}
	resp, err := v.Fuera.Do(req)
	if err != nil {
		return RegistroSinPrueba, "the public transparency log is not reachable: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && m.Origen == "estatica" {
		return RegistroAusente, ""
	}
	if resp.StatusCode != http.StatusOK {
		return RegistroSinPrueba, fmt.Sprintf("the public transparency log responded %s", resp.Status)
	}
	var p PruebaRegistro
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if json.Unmarshal(b, &p) != nil {
		return RegistroSinPrueba, "the inclusion proof is not JSON"
	}
	if p.Tamano != cabeza.Tamano {
		// La copia pública va por delante o por detrás de la marca que se tiene: aún no se sabe.
		return RegistroSinPrueba, fmt.Sprintf("the inclusion proof is for a log of %d entries and the timestamp says %d", p.Tamano, cabeza.Tamano)
	}
	if !DocumentoEnRegistro(tipo, texto, cabeza, p) {
		return RegistroAusente, ""
	}
	return RegistroIncluida, ""
}
