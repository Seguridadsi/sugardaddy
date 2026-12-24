// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Licencias, delegaciones y catálogos de partner en el registro de transparencia
// (docs/diseno/firmas-raiz.md §4, «Documentos»). Se apuntan desde que existe el registro, pero
// las licencias y certificados emitidos antes no están en él: exigirlo de golpe dejaría sin
// trampas de pago a clientes con una licencia buena. Por eso va en dos tiempos:
//
//   - Por defecto, el nodo lo mira y avisa (consola, latido y registro de auditoría) de lo que
//     no está, sin quitar nada.
//   - Con REGISTRO_EXIGIR_DOCUMENTOS=1 en el .env, que trae una versión firmada en su
//     entorno.json cuando todo lo vigente esté apuntado, lo que la copia pública dice que no
//     está no vale. Si no se puede saber (sin red), vale, salvo con REGISTRO_EXIGIR=1 también.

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
	"strings"
	"time"
)

// Variables del .env que deciden si se exige.
const (
	VariableExigirDocumentos = "REGISTRO_EXIGIR_DOCUMENTOS"
	VariableExigirSinRed     = "REGISTRO_EXIGIR"
)

// PoliticaDocumentos: si se exige la prueba de los documentos.
type PoliticaDocumentos struct {
	Exigir       bool // REGISTRO_EXIGIR_DOCUMENTOS=1: lo ausente no vale
	ExigirSinRed bool // REGISTRO_EXIGIR=1: lo que no se ha podido comprobar tampoco
}

// PoliticaDocumentosDe lee la política de un .env (o del entorno, con os.Getenv).
func PoliticaDocumentosDe(get func(string) string) PoliticaDocumentos {
	return PoliticaDocumentos{Exigir: get(VariableExigirDocumentos) == "1", ExigirSinRed: get(VariableExigirSinRed) == "1"}
}

// Bloquea dice si un documento con ese estado del registro deja de valer.
func (p PoliticaDocumentos) Bloquea(estado string) bool {
	switch estado {
	case RegistroAusente:
		return p.Exigir
	case RegistroSinPrueba:
		return p.Exigir && p.ExigirSinRed
	}
	return false
}

// HuellaTexto es la huella (sha256 en hex) con la que un documento firmado va en el registro.
func HuellaTexto(texto string) string {
	h := sha256.Sum256([]byte(texto))
	return hex.EncodeToString(h[:])
}

type docVisto struct {
	estado, detalle string
	cuando          time.Time
}

// ComprobarDocumento mira si un documento firmado (su tipo y el texto que cubre la firma)
// está en el registro, con la misma cabeza que las versiones: la de la copia estática si
// llega. Lo que está se recuerda (el registro solo crece); lo demás se vuelve a mirar a los
// 10 minutos, para no preguntar en cada vuelta desde miles de nodos.
func (v *Vigia) ComprobarDocumento(ctx context.Context, tipo, texto string, ahora time.Time) (string, string) {
	huella := HuellaTexto(texto)
	clave := tipo + " " + huella
	if d, ok := v.docs[clave]; ok && (d.estado == RegistroIncluida || ahora.Sub(d.cuando) < 10*time.Minute) {
		return d.estado, d.detalle
	}
	estado, detalle := v.comprobarDocumento(ctx, tipo, texto, huella, ahora)
	if v.docs == nil {
		v.docs = map[string]docVisto{}
	}
	if len(v.docs) > 64 {
		// Una licencia nueva cada pocos días: no crece sin tope en un proceso que dura meses.
		v.docs = map[string]docVisto{}
	}
	v.docs[clave] = docVisto{estado, detalle, ahora}
	return estado, detalle
}

func (v *Vigia) comprobarDocumento(ctx context.Context, tipo, texto, huella string, ahora time.Time) (string, string) {
	m := v.marcaDelRegistro(ctx, ahora)
	if m == nil || m.Marca.Registro == nil {
		// Como con las versiones (C17): sin marca con cabeza no se ha podido comprobar.
		return RegistroSinPrueba, "could not check whether a " + nombreDocumento(tipo) + " is in the transparency log: no timestamp with a log head is known on this node"
	}
	estado, motivo := v.buscarPrueba(ctx, tipo, texto, huella, m)
	switch estado {
	case RegistroAusente:
		return estado, "a " + nombreDocumento(tipo) + " (" + huella[:16] + ") is not in the public transparency log"
	case RegistroSinPrueba:
		return estado, "could not check whether a " + nombreDocumento(tipo) + " is in the transparency log: " + motivo
	}
	return estado, ""
}

func nombreDocumento(tipo string) string {
	switch tipo {
	case TipoLicencia:
		return "license"
	case TipoDelegacion:
		return "SeguridadSI certificate"
	case TipoCatalogoPartner:
		return "partner catalog"
	}
	return "signed document"
}

// AvisarDocumentos deja el aviso de los documentos (vacío: ninguno) para la consola y el
// latido, junto al de las versiones.
func (v *Vigia) AvisarDocumentos(aviso string) {
	if len(aviso) > 280 {
		aviso = aviso[:280]
	}
	v.avisoDocs = aviso
}

// DocumentosNodo mira en el registro la licencia del nodo y su certificado de MSP, que
// guarda la consola: los pide (GET), los comprueba y le dice qué ha salido y si, con la
// política, alguno deja de valer (POST); la consola lo aplica en su candado.
type DocumentosNodo struct {
	URL      string // …/api/actualizador/documentos
	Token    string
	HTTP     *http.Client
	Vigia    *Vigia
	Politica func() PoliticaDocumentos
}

type documentoConsola struct {
	Tipo  string `json:"tipo"`
	Texto string `json:"texto"`
}

// VeredictoDocumento es lo que se le dice a la consola de cada documento.
type VeredictoDocumento struct {
	Tipo     string `json:"tipo"`
	Huella   string `json:"huella"`
	Estado   string `json:"estado"`
	Bloquear bool   `json:"bloquear"`
}

// Vuelta devuelve el aviso (vacío: nada que contar). Una consola anterior sin la ruta (404)
// no es un error: no hay nada que mirar.
func (d *DocumentosNodo) Vuelta(ctx context.Context, ahora time.Time) (string, error) {
	if d == nil || d.Vigia == nil {
		return "", nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("console: %s", resp.Status)
	}
	var p struct {
		Documentos []documentoConsola `json:"documentos"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&p); err != nil || len(p.Documentos) > 8 {
		return "", errors.New("the console did not deliver the license documents")
	}
	var pol PoliticaDocumentos
	if d.Politica != nil {
		pol = d.Politica()
	}
	veredictos := []VeredictoDocumento{}
	var avisos []string
	for _, doc := range p.Documentos {
		if (doc.Tipo != TipoLicencia && doc.Tipo != TipoDelegacion) || doc.Texto == "" {
			continue
		}
		estado, detalle := d.Vigia.ComprobarDocumento(ctx, doc.Tipo, doc.Texto, ahora)
		b := pol.Bloquea(estado)
		if detalle != "" {
			if b {
				detalle += ": it is not accepted"
			}
			avisos = append(avisos, detalle)
		}
		veredictos = append(veredictos, VeredictoDocumento{Tipo: doc.Tipo, Huella: HuellaTexto(doc.Texto), Estado: estado, Bloquear: b})
	}
	aviso := strings.Join(avisos, "; ")
	cuerpo, _ := json.Marshal(map[string]any{"documentos": veredictos})
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(cuerpo))
	if err != nil {
		return aviso, err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	req.Header.Set("Content-Type", "application/json")
	resp2, err := d.HTTP.Do(req)
	if err != nil {
		return aviso, err
	}
	resp2.Body.Close()
	if resp2.StatusCode >= 300 {
		return aviso, fmt.Errorf("console: %s", resp2.Status)
	}
	return aviso, nil
}

// avisoRegistro junta el aviso de las versiones y el de los documentos.
func (v *Vigia) avisoRegistro() string {
	return strings.TrimPrefix(strings.TrimSuffix(v.registro+"; "+v.avisoDocs, "; "), "; ")
}
