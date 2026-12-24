// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// El paso de Cloud a Community tras la baja del cliente (D3-A del plan del CRA,
// docs/negocio/legal/cra/plan.md, y docs/administrador/clientes/baja.md). Gemelo de
// paquetes/canal/src/baja.ts para el aviso de baja.
//
// El panel contesta al latido de un cliente dado de baja con un aviso firmado con su clave. La
// consola lo guarda, lo enseña y, cuando la baja dura 30 días, nos lo da. Pero «la consola
// informa, él decide»: este actualizador no se fía de ella. Comprueba el aviso con las claves
// del panel que fijó él la primera vez que las vio (claves-panel.json, en la carpeta del nodo;
// solo las cambia una versión de Cloud firmada que traiga clavesPanel, como en la consola), que
// sea para el nodo y el cliente que fijó, que esté vigente y que la baja dure ya 30 días según
// lo firmado. Solo entonces, una sola vez y en un solo sentido (de Cloud a Community; nada aquí
// escribe nunca EDICION=cloud), reescribe .env: EDICION=community, REGISTRO=ghcr.io (sin la
// credencial del registro privado, que la baja ya deshabilitó, y sin TERCEROS si apuntaba a él)
// y PUBLICACION_CLAVES con las
// claves de Community que trajo una versión de Cloud (PUBLICACION_CLAVES_COMMUNITY). Deja una
// copia del .env de antes y el registro del cambio en la máquina, y se lo dice a la consola.
//
// Un 401, un panel caído o un nodo desconocido no llegan nunca aquí como aviso: la consola no
// tiene nada firmado que dar, y lo que diera sin firma del panel no vale.
//
// Los sensores remotos del nodo (otras máquinas, con su propio actualizador) siguen al nodo con
// el mismo código (Baja con Remoto): cuando el nodo ya pasó, la consola les da el aviso firmado con
// el que lo hizo y cada uno lo comprueba con las claves del panel que fijó él.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// FicheroClavesPanel: las claves del panel que fijó este actualizador, y de qué nodo y cliente.
	FicheroClavesPanel = "claves-panel.json"
	// FicheroAntesCloud: el registro del cambio a Community. Existe = ya se hizo (una sola vez).
	FicheroAntesCloud = "antes-cloud.json"
	// FicheroEnvAntesCloud: el .env tal como estaba antes del cambio.
	FicheroEnvAntesCloud = ".env.antes-cloud"
	// VariableClavesCommunity: las claves de Community que deja una versión de Cloud, sin usar
	// hasta el cambio.
	VariableClavesCommunity = "PUBLICACION_CLAVES_COMMUNITY"
	// RegistroCommunity: de dónde descarga un nodo Community.
	RegistroCommunity = "ghcr.io"

	// PlazoBaja: cuánto tiene que durar la baja (fechas firmadas) antes del cambio.
	PlazoBaja = 30 * 24 * time.Hour
	// VigenciaAvisoBaja: cuánto vale un aviso desde que se firmó, como en TypeScript.
	VigenciaAvisoBaja = 2 * time.Hour

	maxClavesPanel = 8
)

var (
	idAvisoBaja  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	rfc3339Aviso = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
)

// AvisoBaja es lo que firma el panel (paquetes/canal/src/baja.ts).
type AvisoBaja struct {
	Tipo    string `json:"tipo"`
	Version int    `json:"version"`
	Nodo    string `json:"nodo"`
	Cliente string `json:"cliente"`
	Baja    string `json:"baja"`
	Emitido string `json:"emitido"`
}

type AvisoBajaFirmado struct {
	Aviso  string  `json:"aviso"`
	Firma  string  `json:"firma"`
	Firmas []Firma `json:"firmas,omitempty"`
}

// ClavesPanel es lo que trae una versión de Cloud firmada para rotar las claves del panel
// (paquetes/canal/src/panel.ts): las claves y las huellas de las que sustituye.
type ClavesPanel struct {
	Claves    []string `json:"claves"`
	Reemplaza []string `json:"reemplaza,omitempty"`
}

func motivoClavesPanel(c *ClavesPanel) error {
	if c == nil || len(c.Claves) == 0 || len(c.Claves) > maxClavesPanel {
		return errors.New("malformed Central keys")
	}
	for _, k := range c.Claves {
		if _, err := ClaveVerificable(k); err != nil {
			return errors.New("a Central key is not an Ed25519 or ECDSA P-256 public key")
		}
	}
	if len(c.Reemplaza) > 16 {
		return errors.New("malformed replaced Central keys")
	}
	for _, h := range c.Reemplaza {
		if !huellaFirma.MatchString(h) {
			return errors.New("malformed replaced Central keys")
		}
	}
	return nil
}

func huellaDeTexto(b64 string) string {
	k, err := ClaveVerificable(b64)
	if err != nil {
		return ""
	}
	return Huella(k)
}

// ClavesPanelTras: la lista nueva de claves del panel de un nodo que confía en `actuales`, si
// esta versión se la cambia; nil si no es para él (otro panel) o no cambia nada. Como
// clavesPanelTras en TypeScript.
func ClavesPanelTras(actuales []string, c *ClavesPanel) []string {
	if motivoClavesPanel(c) != nil {
		return nil
	}
	suyas := map[string]bool{}
	for _, k := range c.Claves {
		suyas[huellaDeTexto(k)] = true
	}
	for _, h := range c.Reemplaza {
		suyas[h] = true
	}
	alguna := false
	for _, k := range actuales {
		if suyas[huellaDeTexto(k)] {
			alguna = true
		}
	}
	if !alguna {
		return nil
	}
	var nuevas []string
	vistas := map[string]bool{}
	for _, k := range c.Claves {
		if !vistas[k] {
			vistas[k] = true
			nuevas = append(nuevas, k)
		}
	}
	igual := len(nuevas) == len(actuales)
	for _, k := range nuevas {
		if !contiene(actuales, k) {
			igual = false
		}
	}
	if igual {
		return nil
	}
	return nuevas
}

func contiene(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// firmadoPorPanel: `firma` con cualquiera de las claves, o una de `firmas` con la de su huella.
func firmadoPorPanel(claves []string, texto, firma string, firmas []Firma) bool {
	if len(firmas) > 8 {
		return false
	}
	for _, b64 := range claves {
		k, err := ClaveVerificable(b64)
		if err != nil {
			continue
		}
		if firma != "" && firmaBuena(k, texto, firma) {
			return true
		}
		for _, f := range firmas {
			if f.Clave == Huella(k) && firmaBuena(k, texto, f.Firma) {
				return true
			}
		}
	}
	return false
}

func fechaAviso(s string) (time.Time, bool) {
	if !rfc3339Aviso.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// VerificarAvisoBaja: firma del panel (con las claves que se dan), forma, que sea para ese nodo
// y ese cliente, y que esté vigente. Como verificarAvisoBaja en TypeScript.
func VerificarAvisoBaja(claves []string, f AvisoBajaFirmado, nodo, cliente string, ahora time.Time) (AvisoBaja, error) {
	return verificarAviso(claves, f, nodo, cliente, ahora, true)
}

// VerificarAvisoBajaDelNodo: lo mismo, pero para el aviso con el que el nodo ya pasó a
// Community, que es lo que recibe un sensor remoto (Baja con Remoto). No caduca a las 2 horas: el nodo
// lo comprobó vigente al usarlo, y el sensor remoto puede llegar días después (apagado, sin red).
// Sigue sin valer uno con fecha del futuro. Firmado por el panel, para su nodo y su cliente, y
// con la baja de 30 días, no lo puede fabricar la consola.
func VerificarAvisoBajaDelNodo(claves []string, f AvisoBajaFirmado, nodo, cliente string, ahora time.Time) (AvisoBaja, error) {
	return verificarAviso(claves, f, nodo, cliente, ahora, false)
}

func verificarAviso(claves []string, f AvisoBajaFirmado, nodo, cliente string, ahora time.Time, caduca bool) (AvisoBaja, error) {
	var a AvisoBaja
	for _, x := range f.Firmas {
		if !huellaFirma.MatchString(x.Clave) || x.Firma == "" {
			return a, errors.New("invalid Central signature")
		}
	}
	if f.Aviso == "" || !firmadoPorPanel(claves, f.Aviso, f.Firma, f.Firmas) {
		return a, errors.New("invalid Central signature")
	}
	if err := json.Unmarshal([]byte(f.Aviso), &a); err != nil || a.Tipo != "baja" {
		return AvisoBaja{}, errors.New("not an offboarding notice")
	}
	if a.Version != 1 {
		return AvisoBaja{}, errors.New("unknown offboarding notice version")
	}
	if !idAvisoBaja.MatchString(a.Nodo) || !idAvisoBaja.MatchString(a.Cliente) {
		return AvisoBaja{}, errors.New("malformed node or customer")
	}
	baja, ok1 := fechaAviso(a.Baja)
	emitido, ok2 := fechaAviso(a.Emitido)
	if !ok1 || !ok2 {
		return AvisoBaja{}, errors.New("malformed dates")
	}
	if baja.After(emitido) {
		return AvisoBaja{}, errors.New("the offboarding date is after the issue date")
	}
	if a.Nodo != nodo {
		return AvisoBaja{}, errors.New("the notice is for another node")
	}
	if a.Cliente != cliente {
		return AvisoBaja{}, errors.New("the notice is for another customer")
	}
	if emitido.After(ahora.Add(VigenciaAvisoBaja)) {
		return AvisoBaja{}, errors.New("the notice has an invalid issue date")
	}
	if caduca && emitido.Before(ahora.Add(-VigenciaAvisoBaja)) {
		return AvisoBaja{}, errors.New("the notice has expired")
	}
	return a, nil
}

// BajaCumplida: si la baja dura ya el plazo, según las fechas firmadas.
func BajaCumplida(a AvisoBaja) bool {
	baja, ok1 := fechaAviso(a.Baja)
	emitido, ok2 := fechaAviso(a.Emitido)
	return ok1 && ok2 && emitido.Sub(baja) >= PlazoBaja
}

// MotivoClavesCommunity: las claves que una versión de Cloud deja para el cambio. Formato de
// PUBLICACION_CLAVES, solo community y delegaciones, y al menos una community ("" si vale).
func MotivoClavesCommunity(texto string) string {
	if strings.TrimSpace(texto) == "" {
		return "malformed Community keys"
	}
	if m := MotivoClaves(texto); m != "" {
		return "Community keys: " + m
	}
	hay := false
	for _, k := range LeerConfianza(texto, "").Claves {
		if k.Uso != "community" && k.Uso != "delegaciones" {
			return "the Community keys can only be for community or delegaciones"
		}
		if k.Uso == "community" {
			hay = true
		}
	}
	if !hay {
		return "the Community keys have no community key"
	}
	return ""
}

// ClavesFijadas es lo que guarda el actualizador del panel la primera vez que lo ve.
type ClavesFijadas struct {
	Nodo    string   `json:"nodo"`
	Cliente string   `json:"cliente"`
	Claves  []string `json:"claves"`
	Desde   string   `json:"desde"`
	// La versión firmada que cambió la lista por última vez (una más vieja no la cambia).
	Version string `json:"version,omitempty"`
	// El `emitida` de la última orden de emergencia aplicada (emergencia_panel.go).
	Emergencia string `json:"emergencia,omitempty"`
}

// LeerClavesFijadas: las del fichero, o ok=false si no hay (o no se entiende).
func LeerClavesFijadas(dir string) (ClavesFijadas, bool) {
	var c ClavesFijadas
	b, err := os.ReadFile(filepath.Join(dir, FicheroClavesPanel))
	if err != nil || json.Unmarshal(b, &c) != nil || len(c.Claves) == 0 || c.Nodo == "" || c.Cliente == "" {
		return ClavesFijadas{}, false
	}
	return c, true
}

func guardarClavesFijadas(dir string, c ClavesFijadas) error {
	b, _ := json.MarshalIndent(c, "", "\t")
	return escribirAtomico(filepath.Join(dir, FicheroClavesPanel), append(b, '\n'), 0o644)
}

// AdoptarClavesPanel: una versión de Cloud firmada (ya comprobada) que trae claves del panel
// cambia las fijadas, si son de este panel y la versión no es más vieja que la que las dio.
func AdoptarClavesPanel(dir string, r Release) (bool, error) {
	if r.ClavesPanel == nil || EdicionDeRelease(r) != "cloud" {
		return false, nil
	}
	c, ok := LeerClavesFijadas(dir)
	if !ok {
		return false, nil
	}
	if c.Version != "" && VueltaAtras(c.Version, r.Version) {
		return false, nil
	}
	nuevas := ClavesPanelTras(c.Claves, r.ClavesPanel)
	if nuevas == nil {
		return false, nil
	}
	c.Claves, c.Version = nuevas, r.Version
	return true, guardarClavesFijadas(dir, c)
}

// AntesCloud es el registro del cambio que queda en la máquina.
type AntesCloud struct {
	Cuando    string `json:"cuando"`
	Nodo      string `json:"nodo"`
	Cliente   string `json:"cliente"`
	Baja      string `json:"baja"`
	Emitido   string `json:"emitido"`
	Informado bool   `json:"informado"`
	// El aviso firmado con el que se hizo: la consola lo comprueba con sus claves del panel.
	Aviso AvisoBajaFirmado `json:"aviso"`
}

func leerAntesCloud(dir string) (AntesCloud, bool) {
	var a AntesCloud
	b, err := os.ReadFile(filepath.Join(dir, FicheroAntesCloud))
	if err != nil || json.Unmarshal(b, &a) != nil {
		return a, err == nil
	}
	return a, true
}

// Baja es la vuelta del actualizador que mira la baja: la del nodo y, con Remoto, la de un sensor
// en otra máquina.
//
// Un sensor remoto sigue a su nodo: habla con la consola por la ruta de los sensores
// (/api/sensor/baja, con el token del sensor), fija las claves del panel la primera vez que la
// consola se las da, como el nodo, y solo recibe aviso cuando el nodo ya pasó: el mismo aviso
// firmado por el panel con el que lo hizo (VerificarAvisoBajaDelNodo, sin caducidad de 2 horas).
// Las claves de Community las trae, como en el nodo, una versión de Cloud firmada
// (PUBLICACION_CLAVES_COMMUNITY en su .env, aplicarConfianza vale para los dos modos); la consola
// no da ninguna. Cambia su .env igual que el nodo, una sola vez y solo hacia Community.
type Baja struct {
	Consola string // p. ej. http://consola:3000
	Token   string
	HTTP    *http.Client
	Local   string // la carpeta del nodo (o del sensor remoto) dentro de este contenedor
	Remoto  bool   // un sensor en otra máquina, que sigue a su nodo
	Log     func(string, ...any)
	Ahora   func() time.Time
}

// ruta: la de la consola que le toca, según sea el nodo o un sensor remoto.
func (b *Baja) ruta() string {
	if b.Remoto {
		return "/api/sensor/baja"
	}
	return "/api/actualizador/baja"
}

func (b *Baja) log(m string, args ...any) {
	if b.Log != nil {
		b.Log(m, args...)
	}
}

func (b *Baja) ahora() time.Time {
	if b.Ahora != nil {
		return b.Ahora()
	}
	return time.Now()
}

type respuestaBaja struct {
	Canal *struct {
		Nodo    string   `json:"nodo"`
		Cliente string   `json:"cliente"`
		Claves  []string `json:"claves"`
	} `json:"canal"`
	Aviso *AvisoBajaFirmado `json:"aviso"`
}

// Vuelta: fija las claves del panel si aún no lo están, las rota con la versión firmada
// instalada y, con un aviso de baja que lo permita, hace el cambio. Devuelve si lo ha hecho.
func (b *Baja) Vuelta(ctx context.Context) (bool, error) {
	envRuta := filepath.Join(b.Local, ".env")
	env, err := LeerEnv(envRuta)
	if err != nil {
		return false, fmt.Errorf("cannot read .env: %w", err)
	}
	get := func(k string) string { return env[k] }
	// Ya hecho: solo queda decírselo a la consola si no lo supo.
	if a, hecho := leerAntesCloud(b.Local); hecho {
		if !a.Informado && a.Nodo != "" {
			if err := b.informar(ctx, a, get("PUBLICACION_CLAVES")); err != nil {
				return false, err
			}
			a.Informado = true
			return false, guardarAntesCloud(b.Local, a, false)
		}
		return false, nil
	}
	// Solo de Cloud a Community: un nodo Community (o de edición desconocida) no hace nada.
	if EdicionDelNodo(get) != "cloud" {
		return false, nil
	}
	r, err := b.pedir(ctx)
	if err != nil {
		return false, err
	}
	fijadas, ok := LeerClavesFijadas(b.Local)
	if !ok {
		if r.Canal == nil || len(r.Canal.Claves) == 0 || len(r.Canal.Claves) > maxClavesPanel {
			return false, nil
		}
		for _, k := range r.Canal.Claves {
			if _, err := ClaveVerificable(k); err != nil {
				return false, errors.New("the console gave a Central key that is not valid")
			}
		}
		if !idAvisoBaja.MatchString(r.Canal.Nodo) || !idAvisoBaja.MatchString(r.Canal.Cliente) {
			return false, errors.New("the console gave a malformed node or customer")
		}
		fijadas = ClavesFijadas{Nodo: r.Canal.Nodo, Cliente: r.Canal.Cliente, Claves: r.Canal.Claves,
			Desde: b.ahora().UTC().Format(time.RFC3339)}
		if err := guardarClavesFijadas(b.Local, fijadas); err != nil {
			return false, err
		}
		b.log("Central keys pinned for the offboarding notice", "nodo", fijadas.Nodo, "claves", len(fijadas.Claves))
	}
	// Las claves nuevas del panel llegan con una versión de Cloud firmada: la instalada.
	b.adoptarDeLaInstalada(get)
	if fijadas, ok = LeerClavesFijadas(b.Local); !ok || r.Aviso == nil {
		return false, nil
	}
	verificar := VerificarAvisoBaja
	if b.Remoto {
		verificar = VerificarAvisoBajaDelNodo
	}
	aviso, err := verificar(fijadas.Claves, *r.Aviso, fijadas.Nodo, fijadas.Cliente, b.ahora())
	if err != nil {
		return false, fmt.Errorf("offboarding notice rejected: %w", err)
	}
	if !BajaCumplida(aviso) {
		return false, nil
	}
	claves := strings.TrimSpace(get(VariableClavesCommunity))
	if m := MotivoClavesCommunity(claves); m != "" {
		return false, fmt.Errorf("cannot move to Community: this node has no valid Community keys yet (%s)", m)
	}
	if err := b.cambiar(env, envRuta, aviso, *r.Aviso, claves); err != nil {
		return false, err
	}
	a, _ := leerAntesCloud(b.Local)
	if err := b.informar(ctx, a, claves); err == nil {
		a.Informado = true
		_ = guardarAntesCloud(b.Local, a, false)
	} else {
		b.log("could not tell the console about the move to Community; will retry", "err", err)
	}
	return true, nil
}

// adoptarDeLaInstalada: la versión firmada instalada (firmado/version.json), si es de Cloud, se
// comprueba con lo que hay en .env y, si trae claves del panel, puede rotar las fijadas.
func (b *Baja) adoptarDeLaInstalada(get func(string) string) {
	bs, err := os.ReadFile(filepath.Join(b.Local, FicheroFirmada))
	if err != nil {
		return
	}
	var f ReleaseFirmada
	if json.Unmarshal(bs, &f) != nil {
		return
	}
	r, err := VerificarEnNodo(ConfianzaDelEntorno(get), "cloud", f)
	if err != nil {
		return
	}
	if cambio, err := AdoptarClavesPanel(b.Local, r); err != nil {
		b.log("could not renew the pinned Central keys", "err", err)
	} else if cambio {
		b.log("pinned Central keys renewed by a signed version", "version", r.Version)
	}
}

// cambiar es el cambio en sí: primero el registro (que hace de cerrojo: si ya existe, no se
// repite), después la copia del .env y el .env nuevo.
func (b *Baja) cambiar(env map[string]string, envRuta string, aviso AvisoBaja, firmado AvisoBajaFirmado, claves string) error {
	a := AntesCloud{Cuando: b.ahora().UTC().Format(time.RFC3339), Nodo: aviso.Nodo, Cliente: aviso.Cliente,
		Baja: aviso.Baja, Emitido: aviso.Emitido, Aviso: firmado}
	if err := guardarAntesCloud(b.Local, a, true); err != nil {
		return fmt.Errorf("cannot record the move to Community: %w", err)
	}
	antes, err := os.ReadFile(envRuta)
	if err != nil {
		return err
	}
	if err := escribirAtomico(filepath.Join(b.Local, FicheroEnvAntesCloud), antes, 0o600); err != nil {
		return fmt.Errorf("cannot keep a copy of .env: %w", err)
	}
	fijar := map[string]string{
		"EDICION":            "community",
		"REGISTRO":           RegistroCommunity,
		"REGISTRO_USUARIO":   "",
		"REGISTRO_TOKEN":     "",
		"PUBLICACION_CLAVES": claves + clavesQueSeQuedan(env["PUBLICACION_CLAVES"]),
	}
	if err := fijarVariables(envRuta, fijar); err != nil {
		return fmt.Errorf("cannot rewrite .env: %w", err)
	}
	// Postgres y Caddy (TERCEROS) tampoco pueden seguir saliendo del registro privado de Cloud:
	// sin su credencial no se descargan, y un compose de Community con otro digest dejaría el
	// nodo sin poder aplicarlo. Sin la variable, el compose usa su valor por defecto y la
	// primera versión de Community pone la suya (entorno.json, «nuevas»).
	if strings.HasSuffix(hostDeRegistro(env["TERCEROS"]), ".azurecr.io") {
		if err := quitarVariables(envRuta, "TERCEROS"); err != nil {
			return fmt.Errorf("cannot rewrite .env: %w", err)
		}
	}
	que := "node"
	if b.Remoto {
		que = "remote sensor"
	}
	b.log(que+" moved from Cloud to Community after the customer was offboarded",
		"cliente", aviso.Cliente, "baja", aviso.Baja, "registro", FicheroAntesCloud)
	return nil
}

// hostDeRegistro: el host de una referencia de registro («host/ruta»), en minúsculas.
func hostDeRegistro(r string) string {
	return strings.ToLower(strings.SplitN(strings.TrimSpace(r), "/", 2)[0])
}

// quitarVariables borra de .env las líneas de esas variables.
func quitarVariables(ruta string, claves ...string) error {
	actual, err := os.ReadFile(ruta)
	if err != nil {
		return err
	}
	var quedan []string
	for _, l := range strings.Split(strings.TrimRight(string(actual), "\n"), "\n") {
		k, _, ok := strings.Cut(l, "=")
		if ok && contiene(claves, strings.TrimSpace(k)) {
			continue
		}
		quedan = append(quedan, l)
	}
	return escribirAtomico(ruta, []byte(strings.Join(quedan, "\n")+"\n"), 0o600)
}

// clavesQueSeQuedan: de las claves de Cloud, la de licencias, para que la licencia que haya
// siga comprobándose hasta su fecha final (lo de pago para por la licencia, CG 10).
func clavesQueSeQuedan(cloud string) string {
	var r []string
	for _, p := range strings.Split(cloud, ",") {
		uso, _, ok := strings.Cut(strings.TrimSpace(p), ":")
		if ok && uso == "licencias" && MotivoClaves(strings.TrimSpace(p)) == "" {
			r = append(r, strings.TrimSpace(p))
		}
	}
	if len(r) == 0 {
		return ""
	}
	return "," + strings.Join(r, ",")
}

// guardarAntesCloud: nuevo=true solo lo crea si no existe (el cambio se hace una sola vez).
func guardarAntesCloud(dir string, a AntesCloud, nuevo bool) error {
	b, _ := json.MarshalIndent(a, "", "\t")
	b = append(b, '\n')
	ruta := filepath.Join(dir, FicheroAntesCloud)
	if !nuevo {
		return escribirAtomico(ruta, b, 0o644)
	}
	f, err := os.OpenFile(ruta, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (b *Baja) pedir(ctx context.Context) (respuestaBaja, error) {
	var r respuestaBaja
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.Consola+b.ruta(), nil)
	if err != nil {
		return r, err
	}
	req.Header.Set("Authorization", "Bearer "+b.Token)
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	// Una consola anterior no tiene la ruta: nada que hacer. Un 401 (token malo o la consola
	// de otro) es un error y tampoco cambia nada.
	if resp.StatusCode == http.StatusNotFound {
		return r, nil
	}
	if resp.StatusCode != http.StatusOK {
		return r, fmt.Errorf("consola: %s", resp.Status)
	}
	return r, json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&r)
}

func (b *Baja) informar(ctx context.Context, a AntesCloud, claves string) error {
	cuerpo, _ := json.Marshal(map[string]any{"nodo": a.Nodo, "cliente": a.Cliente,
		"clavesCommunity": soloCommunity(claves), "aviso": a.Aviso})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.Consola+b.ruta(), bytes.NewReader(cuerpo))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("consola: %s", resp.Status)
	}
	return nil
}

// soloCommunity: lo que la consola necesita para comprobar versiones de Community.
func soloCommunity(claves string) string {
	var r []string
	for _, p := range strings.Split(claves, ",") {
		uso, _, ok := strings.Cut(strings.TrimSpace(p), ":")
		if ok && (uso == "community" || uso == "delegaciones") {
			r = append(r, strings.TrimSpace(p))
		}
	}
	return strings.Join(r, ",")
}
