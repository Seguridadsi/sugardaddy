// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// La raíz de firma fuera de línea (docs/diseno/firmas-raiz.md §2): gemelo de
// paquetes/canal/src/raiz.ts.
//
// Unas pocas llaves raíz (dos YubiKey) firman, con umbral, un documento con caducidad que dice
// cuáles son las claves de trabajo. Rotar la raíz pide el umbral de la vieja y el de la nueva;
// nunca se acepta una versión menor que la conocida ni una caducada.
//
// Un nodo con PUBLICACION_RAIZ en su .env (el ancla: "<umbral>:<pública>,…") ya no se fía de
// las listas de su .env para una versión: cada versión trae su raíz firmada (Release.Raiz), y
// las claves que la pueden firmar salen de ella (Confianza.conRaiz). Sin el ancla, todo sigue
// como antes: es la transición, y la de los Community ya instalados.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type Raiz struct {
	Tipo    string `json:"tipo"`
	Version int64  `json:"version"`
	Emitida string `json:"emitida"`
	Caduca  string `json:"caduca"`
	Raiz    struct {
		Claves []string `json:"claves"`
		Umbral int      `json:"umbral"`
	} `json:"raiz"`
	Claves string `json:"claves"`
	Marcas string `json:"marcas"`
	// La clave de legado que la raíz deja seguir valiendo ("" o sin campo: ninguna). Mientras
	// haya Community instalados que solo la conocen, la raíz la mantiene.
	Legado string `json:"legado,omitempty"`
}

type RaizFirmada struct {
	Raiz   string  `json:"raiz"`
	Firmas []Firma `json:"firmas"`
}

// RaizDeConfianza: las llaves raíz en las que se confía, cuántas hacen falta y la versión vista.
type RaizDeConfianza struct {
	Claves  []string
	Umbral  int
	Version int64
}

const maxRaices = 8

// LeerRaizDeConfianza lee PUBLICACION_RAIZ: "<umbral>:<pública>,<pública>,…".
func LeerRaizDeConfianza(texto string, version int64) (RaizDeConfianza, error) {
	u, lista, ok := strings.Cut(strings.TrimSpace(texto), ":")
	n, err := strconv.Atoi(strings.TrimSpace(u))
	if !ok || err != nil {
		return RaizDeConfianza{}, errors.New("malformed root")
	}
	claves := LeerClavesMarca(lista)
	if n < 1 || n > len(claves) {
		return RaizDeConfianza{}, errors.New("malformed root threshold")
	}
	return RaizDeConfianza{Claves: claves, Umbral: n, Version: version}, nil
}

// cuantasFirman: cuántas claves distintas de la lista firmaron el texto.
func cuantasFirman(claves []string, texto string, firmas []Firma) int {
	vistas := map[string]bool{}
	for i, f := range firmas {
		if i >= 16 {
			break
		}
		for _, c := range claves {
			pub, err := ClaveVerificable(c)
			if err != nil || vistas[f.Clave] || Huella(pub) != f.Clave {
				continue
			}
			if firmaBuena(pub, texto, f.Firma) {
				vistas[f.Clave] = true
			}
		}
	}
	return len(vistas)
}

func (r Raiz) motivo() error {
	if r.Tipo != "raiz" {
		return errors.New("it is not a root document")
	}
	if r.Version < 1 {
		return errors.New("malformed root version")
	}
	if _, err := time.Parse(time.RFC3339, r.Emitida); err != nil {
		return errors.New("malformed root dates")
	}
	if _, err := time.Parse(time.RFC3339, r.Caduca); err != nil {
		return errors.New("malformed root dates")
	}
	k := r.Raiz.Claves
	if len(k) == 0 || len(k) > maxRaices {
		return errors.New("malformed root keys")
	}
	vistas := map[string]bool{}
	for _, c := range k {
		if _, err := ClaveVerificable(c); err != nil || vistas[c] {
			return errors.New("malformed root keys")
		}
		vistas[c] = true
	}
	if r.Raiz.Umbral < 1 || r.Raiz.Umbral > len(k) {
		return errors.New("malformed root threshold")
	}
	if m := MotivoClaves(r.Claves); m != "" {
		return errors.New(m)
	}
	if m := MotivoClavesMarca(r.Marcas); m != "" {
		return errors.New(m)
	}
	if r.Legado != "" {
		if _, err := ClaveVerificable(r.Legado); err != nil {
			return errors.New("malformed legacy key")
		}
	}
	return nil
}

// VerificarRaiz comprueba una raíz contra la de confianza y devuelve la nueva confianza.
func VerificarRaiz(c RaizDeConfianza, f RaizFirmada, ahora time.Time) (Raiz, RaizDeConfianza, error) {
	r, nueva, err := verificarRaizFirmas(c, f)
	if err != nil {
		return Raiz{}, c, err
	}
	if err := r.vigente(ahora); err != nil {
		return Raiz{}, c, err
	}
	return r, nueva, nil
}

func (r Raiz) vigente(ahora time.Time) error {
	caduca, _ := time.Parse(time.RFC3339, r.Caduca)
	if !caduca.After(ahora) {
		return errors.New("the signing root has expired (" + r.Caduca + "): SeguridadSI has to renew it")
	}
	return nil
}

// verificarRaizFirmas: todo menos la caducidad. Para volver a comprobar lo ya instalado (la
// integridad, el catálogo del sensor): una versión aceptada no deja de ser auténtica porque
// su raíz caduque después. La caducidad se mira solo al aceptar una versión (RaizVigente).
func verificarRaizFirmas(c RaizDeConfianza, f RaizFirmada) (Raiz, RaizDeConfianza, error) {
	var r Raiz
	if err := json.Unmarshal([]byte(f.Raiz), &r); err != nil {
		return Raiz{}, c, errors.New("it is not a root document")
	}
	if err := r.motivo(); err != nil {
		return Raiz{}, c, err
	}
	if r.Version < c.Version {
		return Raiz{}, c, fmt.Errorf("root version %d is older than %d", r.Version, c.Version)
	}
	if cuantasFirman(c.Claves, f.Raiz, f.Firmas) < c.Umbral {
		return Raiz{}, c, errors.New("not enough signatures from the trusted root")
	}
	if r.Version > c.Version && cuantasFirman(r.Raiz.Claves, f.Raiz, f.Firmas) < r.Raiz.Umbral {
		return Raiz{}, c, errors.New("the new root is not signed by its own keys")
	}
	if len(f.Firmas) > 16 {
		return Raiz{}, c, errors.New("malformed root signatures")
	}
	return r, RaizDeConfianza{Claves: r.Raiz.Claves, Umbral: r.Raiz.Umbral, Version: r.Version}, nil
}

// Ancla: el texto de PUBLICACION_RAIZ de una raíz de confianza.
func (c RaizDeConfianza) Ancla() string {
	return strconv.Itoa(c.Umbral) + ":" + strings.Join(c.Claves, ",")
}

// raizDelEntorno lee el ancla (PUBLICACION_RAIZ) y la versión de raíz ya vista
// (PUBLICACION_RAIZ_VERSION). Sin ancla, nil: el nodo va como antes. Con un ancla que no se
// entiende, error: falla cerrado, nunca vuelve en silencio a fiarse solo del .env.
func raizDelEntorno(get func(string) string) (*RaizDeConfianza, error) {
	ancla := strings.TrimSpace(get("PUBLICACION_RAIZ"))
	if ancla == "" {
		return nil, nil
	}
	var v int64
	if t := strings.TrimSpace(get("PUBLICACION_RAIZ_VERSION")); t != "" {
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil || n < 0 {
			return nil, errors.New("PUBLICACION_RAIZ_VERSION is malformed")
		}
		v = n
	}
	c, err := LeerRaizDeConfianza(ancla, v)
	if err != nil {
		return nil, errors.New("PUBLICACION_RAIZ is malformed")
	}
	return &c, nil
}

// conRaiz: la confianza para comprobar esta versión en un nodo con ancla. La raíz que trae la
// versión tiene que valer contra el ancla (firmas y versión no menor que la vista); las claves
// de trabajo y la de legado salen de ella, no del .env. Sin ancla, la confianza tal cual.
func (c Confianza) conRaiz(f ReleaseFirmada) (Confianza, *Raiz, error) {
	if c.raizMal != nil {
		return Confianza{}, nil, c.raizMal
	}
	if c.Raiz == nil {
		return c, nil, nil
	}
	rf, err := raizDeLaVersion(f.Release)
	if err != nil {
		return Confianza{}, nil, err
	}
	if rf == nil {
		return Confianza{}, nil, errors.New("the version does not carry the signing root this node requires")
	}
	r, _, err := verificarRaizFirmas(*c.Raiz, *rf)
	if err != nil {
		return Confianza{}, nil, fmt.Errorf("signing root: %w", err)
	}
	efectiva := LeerConfianza(r.Claves, r.Legado)
	efectiva.Raiz = c.Raiz
	return efectiva, &r, nil
}

// raizDeLaVersion: la raíz firmada que lleva el texto de una versión, o nil si no la lleva.
func raizDeLaVersion(texto string) (*RaizFirmada, error) {
	var x struct {
		Raiz *RaizFirmada `json:"raiz"`
	}
	if err := json.Unmarshal([]byte(texto), &x); err != nil {
		return nil, errors.New("the version is not signed by SeguridadSI")
	}
	return x.Raiz, nil
}

// RaizVigente: al aceptar una versión nueva, la raíz que trae no puede estar caducada (las
// claves de trabajo caducan con ella). Sin ancla, nil. Lo miran el actualizador antes de
// lanzar el auxiliar y el auxiliar antes de tocar nada.
func RaizVigente(c Confianza, f ReleaseFirmada, ahora time.Time) error {
	if c.Raiz == nil && c.raizMal == nil {
		return nil
	}
	_, r, err := c.conRaiz(f)
	if err != nil {
		return err
	}
	return r.vigente(ahora)
}
