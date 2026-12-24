// SPDX-License-Identifier: AGPL-3.0-only

// Package actualizador cambia las imágenes de los servicios del nodo a las de
// una versión firmada, y vuelve atrás si la nueva no arranca sana.
//
// Es el único proceso del nodo con el socket de Docker. La consola le dice
// qué versión toca, pero él no se fía: vuelve a verificar la firma con la
// clave de publicación que lleva fijada.
package actualizador

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type Release struct {
	Version   string            `json:"version"`
	Publicada string            `json:"publicada"`
	Notas     string            `json:"notas"`
	Servicios map[string]string `json:"servicios"`
	// Imagen del actualizador, que también hace de auxiliar al aplicar la configuración.
	Actualizador string `json:"actualizador,omitempty"`
	// Configuración firmada del nodo y del sensor remoto (desde la 0.12).
	Nodo         *Configuracion `json:"nodo,omitempty"`
	SensorRemoto *Configuracion `json:"sensorRemoto,omitempty"`
	// Desde la 0.25 (docs/diseno/claves-y-catalogo.md): las claves en las que confiar,
	// lo único que el sensor puede arrancar (huellas de manifiesto por módulo) y de qué
	// commit sale.
	Confianza *ConfianzaNueva     `json:"confianza,omitempty"`
	Catalogo  map[string][]string `json:"catalogo,omitempty"`
	Commit    string              `json:"commit,omitempty"`
	// Seccomp: por módulo y arquitectura (amd64, arm64), las llamadas al sistema que se
	// le vieron a la trampa en el banco (docs/diseno/aislamiento-trampas.md §4c). sd-motor
	// las cruza con el perfil común; sin entrada, el común. Los nodos de antes lo ignoran.
	Seccomp map[string]map[string][]string `json:"seccomp,omitempty"`
	// Las mismas listas en formato compacto (desde la 0.33.21): cada lista distinta una sola
	// vez en SeccompListas y, por módulo, el índice de la suya en SeccompDe. Así caben todas
	// en el tope de la versión para los nodos. Se prefieren a Seccomp (ListaSeccomp).
	SeccompListas []map[string][]string `json:"seccompListas,omitempty"`
	SeccompDe     map[string]int        `json:"seccompDe,omitempty"`
	// Urgente: un arreglo de seguridad que se salta el retardo mínimo de la política de
	// cambios del cliente, pero no su aprobación (politica.go). Va firmado: el panel no
	// puede marcar urgente una versión que no lo es.
	Urgente bool `json:"urgente,omitempty"`
	// Motor: el Docker que fija la versión (docs/diseno/cortafuegos-anfitrion.md, plan
	// de fortificación §1.1). La consola avisa si la máquina va por detrás y el
	// appliance sube a él con estos paquetes y sus sha256. Los nodos de antes lo ignoran.
	Motor *MotorFijado `json:"motor,omitempty"`
	// Las claves del panel de SeguridadSI (solo Cloud, paquetes/canal/src/panel.ts): aquí solo
	// rotan las que fijó este actualizador para el aviso de baja (baja.go, D3-A).
	ClavesPanel *ClavesPanel `json:"clavesPanel,omitempty"`
	// La raíz de firma vigente (raiz.go, docs/diseno/firmas-raiz.md §2): firmada por las
	// llaves raíz, dice qué claves de trabajo valen y hasta cuándo. Un nodo con ancla
	// (PUBLICACION_RAIZ) la exige; los de antes la ignoran.
	Raiz *RaizFirmada `json:"raiz,omitempty"`
	// La lista de revocación (docs/diseno/revocacion.md): sha256 en hex de los certificados de
	// delegación (MSP, partner, registro) y de las claves que SeguridadSI retira antes de que
	// caduquen. El sensor para las trampas de un partner retirado y no las arranca
	// (catalogo.ReglaCaducadas y Regla). Gemela de paquetes/canal/src/revocados.ts.
	Revocados []string `json:"revocados,omitempty"`
	// El nombre de antes (0.32.1, solo partner): se sigue leyendo, unido (TodosRevocados).
	PartnersRetirados []string `json:"partnersRetirados,omitempty"`
}

// Revocado: si la huella está en la lista de revocación de la versión, con el nombre de hoy o
// con el de antes.
func (r Release) Revocado(huella string) bool {
	return huella != "" && (slices.Contains(r.Revocados, huella) || slices.Contains(r.PartnersRetirados, huella))
}

// ConfianzaNueva es la lista de claves que una versión deja en el .env, y si retira la de legado.
type ConfianzaNueva struct {
	Claves        string `json:"claves"`
	RetirarLegado bool   `json:"retirarLegado,omitempty"`
	// Las claves de la marca de tiempo (PUBLICACION_MARCAS, docs/diseno/firmas-raiz.md), aparte:
	// los nodos de antes ignoran este campo, y no rechazarían la versión.
	Marcas string `json:"marcas,omitempty"`
	// Las claves de Community que una versión de Cloud deja para cuando su cliente se dé de baja
	// y el nodo pase a Community (D3-A, baja.go): PUBLICACION_CLAVES_COMMUNITY, sin usar hasta
	// entonces. Los nodos de antes ignoran este campo.
	Community string `json:"community,omitempty"`
	// El ancla de la raíz de firma ("<umbral>:<pública>,…"), para los nodos que aún no la
	// tienen: se escribe una vez en PUBLICACION_RAIZ y desde entonces solo la cambia una raíz
	// nueva firmada por la vieja. Exige que la versión traiga esa raíz y que sus listas sean
	// las de la raíz. Los nodos de antes ignoran este campo.
	Raiz string `json:"raiz,omitempty"`
}

// Configuracion son los ficheros del compose (y el Caddyfile del nodo) y las
// variables nuevas de .env, firmados con la versión.
type Configuracion struct {
	Ficheros map[string]string `json:"ficheros"`
	Entorno  *struct {
		Nuevas  map[string]string `json:"nuevas,omitempty"`
		Generar []string          `json:"generar,omitempty"`
	} `json:"entorno,omitempty"`
}

// FicherosPermitidos dice qué ficheros puede traer cada sección. Ni uno más.
var FicherosPermitidos = map[string][]string{
	"nodo":         {"compose.yml", "Caddyfile"},
	"sensorRemoto": {"compose.yml"},
}

const maxFichero = 64 * 1024

var claveEntorno = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func validarConfiguracion(seccion string, c *Configuracion) error {
	if c == nil {
		return nil
	}
	if len(c.Ficheros) == 0 {
		return fmt.Errorf("%s: no files", seccion)
	}
	for nombre, texto := range c.Ficheros {
		if !slices.Contains(FicherosPermitidos[seccion], nombre) {
			return fmt.Errorf("%s: file not allowed (%s)", seccion, nombre)
		}
		if len(texto) > maxFichero {
			return fmt.Errorf("%s: %s exceeds 64 KB", seccion, nombre)
		}
	}
	if _, ok := c.Ficheros["compose.yml"]; !ok {
		return fmt.Errorf("%s: compose.yml is missing", seccion)
	}
	if c.Entorno != nil {
		for k, v := range c.Entorno.Nuevas {
			if !claveEntorno.MatchString(k) || strings.ContainsAny(v, "\r\n") || len(v) > 1024 {
				return fmt.Errorf("%s: malformed environment variable (%s)", seccion, k)
			}
		}
		for _, k := range c.Entorno.Generar {
			if !claveEntorno.MatchString(k) {
				return fmt.Errorf("%s: variable a generar mal formada (%s)", seccion, k)
			}
		}
	}
	return nil
}

type ReleaseFirmada struct {
	Release string  `json:"release"`
	Firma   string  `json:"firma"`
	Firmas  []Firma `json:"firmas,omitempty"`
}

var (
	semver         = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	imagen         = regexp.MustCompile(`^([a-z0-9.-]+(:[0-9]+)?/)?[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
	servicio       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	moduloCatalogo = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	huellaCatalogo = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitRelease  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	huellaFirma    = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ClavePublica lee una clave Ed25519 en DER (spki) base64, como la genera paquetes/canal.
func ClavePublica(b64 string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the publishing key is not Ed25519")
	}
	return pub, nil
}

// Verificar comprueba la firma sobre el texto exacto, con una clave del uso de su
// edición (cloud o community) o con la de legado, y lo que la versión promete: número de
// versión válido, imágenes fijadas por digest y la forma de lo nuevo de la 0.25.
func Verificar(c Confianza, f ReleaseFirmada) (Release, error) {
	var r Release
	if err := json.Unmarshal([]byte(f.Release), &r); err != nil {
		return Release{}, errors.New("the version is not signed by SeguridadSI")
	}
	// encoding/json casa los campos sin mirar mayúsculas: «Catalogo» valdría aquí y no en
	// TypeScript. Una clave conocida escrita de otra forma no se acepta (paridad con TS).
	if err := clavesExactas(f.Release); err != nil {
		return Release{}, err
	}
	if len(f.Firmas) > 8 {
		return Release{}, errors.New("malformed signature list")
	}
	for _, x := range f.Firmas {
		if !huellaFirma.MatchString(x.Clave) || x.Firma == "" {
			return Release{}, errors.New("malformed signature list")
		}
	}
	// Con ancla, las claves salen de la raíz que trae la versión (raiz.go).
	c, raiz, err := c.conRaiz(f)
	if err != nil {
		return Release{}, err
	}
	if raiz != nil && r.Confianza != nil {
		if !subLista(r.Confianza.Claves, raiz.Claves) || !subLista(r.Confianza.Marcas, raiz.Marcas) {
			return Release{}, errors.New("the version's trusted keys are not the ones of its signing root")
		}
	}
	uso := EdicionDeRelease(r)
	if !c.HayClave(uso) {
		return Release{}, errSinClave
	}
	if c.FirmadoPor(uso, f.Release, f.Firma, f.Firmas) == "" {
		return Release{}, errors.New("the version is not signed by SeguridadSI")
	}
	if !semver.MatchString(r.Version) {
		return r, errors.New("malformed version number")
	}
	if len(r.Servicios) == 0 {
		return r, errors.New("the version includes no services")
	}
	for s, img := range r.Servicios {
		if !servicio.MatchString(s) || !imagen.MatchString(img) {
			return r, fmt.Errorf("image for %s has no digest or is malformed", s)
		}
	}
	if r.Actualizador != "" && !imagen.MatchString(r.Actualizador) {
		return r, errors.New("updater image has no digest or is malformed")
	}
	for seccion, c := range map[string]*Configuracion{"nodo": r.Nodo, "sensorRemoto": r.SensorRemoto} {
		if err := validarConfiguracion(seccion, c); err != nil {
			return r, err
		}
		if c != nil && r.Actualizador == "" {
			return r, errors.New("a version with configuration must include the updater")
		}
	}
	if err := validarNovedades(r, uso); err != nil {
		return r, err
	}
	return r, nil
}

// validarNovedades comprueba la forma de la confianza, el catálogo y el commit.
func validarNovedades(r Release, uso string) error {
	if r.Raiz != nil && (r.Raiz.Raiz == "" || len(r.Raiz.Firmas) == 0 || len(r.Raiz.Firmas) > 16) {
		return errors.New("malformed signing root")
	}
	if r.Confianza != nil {
		if m := MotivoClaves(r.Confianza.Claves); m != "" {
			return errors.New(m)
		}
		if err := validarAncla(r); err != nil {
			return err
		}
		if m := MotivoClavesMarca(r.Confianza.Marcas); m != "" {
			return errors.New("timestamp keys: " + m)
		}
		propia := false
		for _, k := range LeerConfianza(r.Confianza.Claves, "").Claves {
			if uso != "" && k.Uso == uso {
				propia = true
			}
		}
		if r.Confianza.Community != "" {
			if m := MotivoClavesCommunity(r.Confianza.Community); m != "" {
				return errors.New(m)
			}
			if uso != "cloud" {
				return errors.New("only a Cloud version carries the Community keys")
			}
		}
		// Sin una clave de su propio uso, el nodo no podría comprobar la versión siguiente.
		if !propia {
			return errors.New("the trusted keys leave this edition without a key")
		}
		// Sin legado, cada cosa que el nodo comprueba necesita su clave: las licencias en
		// Cloud y las delegaciones (MSP, registro) en las dos.
		if r.Confianza.RetirarLegado {
			usos := map[string]bool{}
			for _, k := range LeerConfianza(r.Confianza.Claves, "").Claves {
				usos[k.Uso] = true
			}
			if !usos["delegaciones"] || (uso == "cloud" && !usos["licencias"]) {
				return errors.New("retiring the legacy key would leave licenses or delegations without a key")
			}
		}
	}
	if r.ClavesPanel != nil {
		if err := motivoClavesPanel(r.ClavesPanel); err != nil {
			return err
		}
	}
	if len(r.Catalogo) > 500 {
		return errors.New("the decoy catalog is too large")
	}
	for m, hs := range r.Catalogo {
		if !moduloCatalogo.MatchString(m) || len(hs) == 0 || len(hs) > 8 {
			return fmt.Errorf("malformed decoy catalog entry (%.64s)", m)
		}
		for _, h := range hs {
			if !huellaCatalogo.MatchString(h) {
				return fmt.Errorf("malformed decoy catalog entry (%.64s)", m)
			}
		}
	}
	if r.Commit != "" && !commitRelease.MatchString(r.Commit) {
		return errors.New("malformed commit")
	}
	if err := validarSeccomp(r.Seccomp); err != nil {
		return err
	}
	if err := validarSeccompCompacto(r.SeccompListas, r.SeccompDe); err != nil {
		return err
	}
	return ValidarMotor(r.Motor)
}

// clavesExactas rechaza una clave de primer nivel que coincide con un campo conocido salvo en
// mayúsculas («Servicios», «CATALOGO»): Go la leería y TypeScript no.
func clavesExactas(texto string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(texto), &m); err != nil {
		return errors.New("the version is not signed by SeguridadSI")
	}
	conocidas := []string{"version", "publicada", "notas", "servicios", "actualizador", "nodo", "sensorRemoto", "confianza", "catalogo", "commit", "urgente", "motor", "seccomp", "seccompListas", "seccompDe", "clavesPanel", "raiz"}
	for k := range m {
		for _, c := range conocidas {
			if k != c && strings.EqualFold(k, c) {
				return fmt.Errorf("unexpected field %q in the version", k)
			}
		}
	}
	return nil
}

var (
	arquitecturaSeccomp = []string{"amd64", "arm64"}
	llamadaSeccomp      = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
)

// validarSeccomp: la forma de las listas por trampa. Lo que dicen no hace falta
// creerlo: sd-motor solo se queda con lo que también deja el perfil común.
func validarSeccomp(s map[string]map[string][]string) error {
	if len(s) > 500 {
		return errors.New("the seccomp lists are too large")
	}
	for m, porArq := range s {
		if !moduloCatalogo.MatchString(m) || len(porArq) == 0 {
			return fmt.Errorf("malformed seccomp entry (%.64s)", m)
		}
		for arq, ls := range porArq {
			if !slices.Contains(arquitecturaSeccomp, arq) || len(ls) == 0 || len(ls) > 400 {
				return fmt.Errorf("malformed seccomp entry (%.64s)", m)
			}
			for _, l := range ls {
				if !llamadaSeccomp.MatchString(l) {
					return fmt.Errorf("malformed seccomp entry (%.64s)", m)
				}
			}
		}
	}
	return nil
}

// validarSeccompCompacto: como validarSeccomp, y cada índice de SeccompDe apunta a una lista.
// Las dos piezas van juntas: una sin la otra no sirve.
func validarSeccompCompacto(listas []map[string][]string, de map[string]int) error {
	if listas == nil && de == nil {
		return nil
	}
	if listas == nil || de == nil {
		return errors.New("malformed compact seccomp lists")
	}
	if len(listas) > 500 || len(de) > 500 {
		return errors.New("the seccomp lists are too large")
	}
	for i, porArq := range listas {
		if err := validarSeccomp(map[string]map[string][]string{"lista": porArq}); err != nil {
			return fmt.Errorf("malformed compact seccomp list %d", i)
		}
	}
	for m, i := range de {
		if !moduloCatalogo.MatchString(m) || i < 0 || i >= len(listas) {
			return fmt.Errorf("malformed seccomp entry (%.64s)", m)
		}
	}
	return nil
}

// ListaSeccomp: la lista firmada de un módulo para una arquitectura, primero del formato
// compacto y si no de Seccomp (nil si no hay).
func (r Release) ListaSeccomp(modulo, arq string) []string {
	if i, ok := r.SeccompDe[modulo]; ok && i >= 0 && i < len(r.SeccompListas) {
		if l := r.SeccompListas[i][arq]; l != nil {
			return l
		}
	}
	return r.Seccomp[modulo][arq]
}

// validarAncla: una versión que da el ancla de la raíz (confianza.raiz) tiene que traer una raíz
// que valga contra esa ancla, y sus listas tienen que ser las de la raíz: el nodo que la aplica
// pasa a fiarse solo de la raíz. Las listas de una versión son las de su edición (A3): todas
// sus entradas tienen que estar en la raíz.
func validarAncla(r Release) error {
	ancla := strings.TrimSpace(r.Confianza.Raiz)
	if ancla == "" {
		return nil
	}
	c, err := LeerRaizDeConfianza(ancla, 0)
	if err != nil {
		return errors.New("malformed signing root anchor")
	}
	if r.Raiz == nil {
		return errors.New("a version that sets the signing root anchor must carry the root")
	}
	raiz, _, err := verificarRaizFirmas(c, *r.Raiz)
	if err != nil {
		return fmt.Errorf("signing root: %w", err)
	}
	if !subLista(r.Confianza.Claves, raiz.Claves) || !subLista(r.Confianza.Marcas, raiz.Marcas) {
		return errors.New("the version's trusted keys are not the ones of its signing root")
	}
	if raiz.Raiz.Umbral != c.Umbral || !mismaLista(strings.Join(raiz.Raiz.Claves, ","), strings.Join(c.Claves, ",")) {
		return errors.New("the signing root anchor is not the root the version carries")
	}
	return nil
}

// subLista: cada entrada de a (separadas por comas) está en b.
func subLista(a, b string) bool {
	en := map[string]bool{}
	for _, p := range strings.Split(b, ",") {
		en[strings.TrimSpace(p)] = true
	}
	for _, p := range strings.Split(a, ",") {
		if p = strings.TrimSpace(p); p != "" && !en[p] {
			return false
		}
	}
	return true
}
