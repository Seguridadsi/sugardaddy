// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// El paso de Cloud a Community tras la baja (D3-A): el actualizador solo cambia de edición con
// un aviso firmado por el panel con las claves que fijó él, de 30 días de baja y vigente; nunca
// de Community a Cloud; una sola vez.

var ahoraBaja = time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC)

func avisoDePrueba(cambios func(*AvisoBaja)) AvisoBaja {
	a := AvisoBaja{Tipo: "baja", Version: 1, Nodo: "nodo-1", Cliente: "cliente-1",
		Baja: "2026-10-01T09:00:00.000Z", Emitido: "2026-11-05T10:00:00.000Z"}
	if cambios != nil {
		cambios(&a)
	}
	return a
}

func firmarAviso(t *testing.T, priv ed25519.PrivateKey, a AvisoBaja) AvisoBajaFirmado {
	t.Helper()
	b, _ := json.Marshal(a)
	return AvisoBajaFirmado{Aviso: string(b), Firma: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}
}

// El vector lo genera TypeScript (paquetes/canal/src/vectores/baja.json): Ed25519 en `firma` y
// P-256 (la del HSM del panel) en `firmas`.
func TestVectorAvisoBaja(t *testing.T) {
	b, err := os.ReadFile("../../../paquetes/canal/src/vectores/baja.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Claves  []string         `json:"clavesPanel"`
		Ahora   string           `json:"ahora"`
		Firmado AvisoBajaFirmado `json:"firmado"`
		Aviso   AvisoBaja        `json:"aviso"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	ahora, _ := time.Parse(time.RFC3339, v.Ahora)
	a, err := VerificarAvisoBaja(v.Claves, v.Firmado, v.Aviso.Nodo, v.Aviso.Cliente, ahora)
	if err != nil || a != v.Aviso {
		t.Fatalf("el vector debería pasar: %v %+v", err, a)
	}
	if !BajaCumplida(a) {
		t.Fatal("el vector lleva más de 30 días de baja")
	}
	// Solo con la P-256, por su firma de `firmas`.
	if _, err := VerificarAvisoBaja(v.Claves[1:], v.Firmado, v.Aviso.Nodo, v.Aviso.Cliente, ahora); err != nil {
		t.Fatalf("la firma P-256 debería bastar: %v", err)
	}
	tocado := v.Firmado
	tocado.Aviso = strings.Replace(tocado.Aviso, "2026-10-01", "2026-09-01", 1)
	if _, err := VerificarAvisoBaja(v.Claves, tocado, v.Aviso.Nodo, v.Aviso.Cliente, ahora); err == nil {
		t.Fatal("tocar la fecha de baja tras firmar debería invalidarlo")
	}
}

func TestVerificarAvisoBaja(t *testing.T) {
	pub, priv := claveB64(t)
	_, otra := claveB64(t)
	claves := []string{pub}
	if _, err := VerificarAvisoBaja(claves, firmarAviso(t, priv, avisoDePrueba(nil)), "nodo-1", "cliente-1", ahoraBaja); err != nil {
		t.Fatalf("un aviso bueno debería pasar: %v", err)
	}
	casos := map[string]struct {
		f             AvisoBajaFirmado
		nodo, cliente string
		ahora         time.Time
	}{
		"firmado con otra clave": {firmarAviso(t, otra, avisoDePrueba(nil)), "nodo-1", "cliente-1", ahoraBaja},
		"sin firma":              {AvisoBajaFirmado{Aviso: `{"tipo":"baja"}`}, "nodo-1", "cliente-1", ahoraBaja},
		"vacío (un 401)":         {AvisoBajaFirmado{}, "nodo-1", "cliente-1", ahoraBaja},
		"otro tipo":              {firmarAviso(t, priv, avisoDePrueba(func(a *AvisoBaja) { a.Tipo = "estado" })), "nodo-1", "cliente-1", ahoraBaja},
		"otro nodo":              {firmarAviso(t, priv, avisoDePrueba(nil)), "nodo-2", "cliente-1", ahoraBaja},
		"otro cliente":           {firmarAviso(t, priv, avisoDePrueba(nil)), "nodo-1", "cliente-2", ahoraBaja},
		"viejo":                  {firmarAviso(t, priv, avisoDePrueba(nil)), "nodo-1", "cliente-1", ahoraBaja.Add(3 * time.Hour)},
		"del futuro":             {firmarAviso(t, priv, avisoDePrueba(nil)), "nodo-1", "cliente-1", ahoraBaja.Add(-3 * time.Hour)},
		"baja tras la emisión": {firmarAviso(t, priv, avisoDePrueba(func(a *AvisoBaja) { a.Baja = "2026-11-06T00:00:00Z" })),
			"nodo-1", "cliente-1", ahoraBaja},
	}
	for nombre, c := range casos {
		if _, err := VerificarAvisoBaja(claves, c.f, c.nodo, c.cliente, c.ahora); err == nil {
			t.Errorf("%s: no debería pasar", nombre)
		}
	}
	if BajaCumplida(avisoDePrueba(func(a *AvisoBaja) { a.Baja = "2026-10-10T00:00:00Z" })) {
		t.Fatal("26 días de baja no son 30")
	}
}

// Un nodo Cloud de prueba: su .env, las claves de Community que le dejó una versión y una
// consola de mentira que contesta lo que se le diga y apunta lo que le cuentan.
type nodoBaja struct {
	dir     string
	panel   string
	privada ed25519.PrivateKey
	canal   map[string]any
	aviso   *AvisoBajaFirmado
	caida   bool
	// noAutorizado: la consola contesta 401 (token malo, otra consola).
	noAutorizado bool
	recibido     []map[string]any
	b            *Baja
}

func nuevoNodoBaja(t *testing.T, env string) *nodoBaja {
	t.Helper()
	pub, priv := claveB64(t)
	n := &nodoBaja{dir: t.TempDir(), panel: pub, privada: priv}
	n.canal = map[string]any{"nodo": "nodo-1", "cliente": "cliente-1", "claves": []string{pub}}
	if err := os.WriteFile(filepath.Join(n.dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != n.b.ruta() || n.noAutorizado {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if n.caida {
			http.Error(w, "caída", http.StatusBadGateway)
			return
		}
		if r.Method == http.MethodPost {
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			n.recibido = append(n.recibido, b)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"canal": n.canal, "aviso": n.aviso})
	}))
	t.Cleanup(srv.Close)
	n.b = &Baja{Consola: srv.URL, Token: "tok", HTTP: srv.Client(), Local: n.dir,
		Ahora: func() time.Time { return ahoraBaja }}
	return n
}

func (n *nodoBaja) env(t *testing.T) map[string]string {
	t.Helper()
	e, err := LeerEnv(filepath.Join(n.dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func envCloud(t *testing.T) (string, string) {
	t.Helper()
	cloud, _ := claveB64(t)
	licencias, _ := claveB64(t)
	community, _ := claveB64(t)
	delegaciones, _ := claveB64(t)
	claves := "community:" + community + ",delegaciones:" + delegaciones
	return "EDICION=cloud\nREGISTRO=sdejemplo.azurecr.io\nREGISTRO_USUARIO=nodo\nREGISTRO_TOKEN=secreto\n" +
		"TERCEROS=sdejemplo.azurecr.io/terceros\n" +
		"PUBLICACION_CLAVES=cloud:" + cloud + ",licencias:" + licencias + "\n" +
		VariableClavesCommunity + "=" + claves + "\n", claves
}

func TestBajaSoloConAvisoFirmadoValido(t *testing.T) {
	env, _ := envCloud(t)
	n := nuevoNodoBaja(t, env)
	ctx := context.Background()

	// Sin aviso (la consola no tiene nada firmado: un 401, el panel caído): fija las claves y nada más.
	if cambio, err := n.b.Vuelta(ctx); cambio || err != nil {
		t.Fatalf("sin aviso no cambia nada: %v %v", cambio, err)
	}
	f, ok := LeerClavesFijadas(n.dir)
	if !ok || f.Nodo != "nodo-1" || len(f.Claves) != 1 || f.Claves[0] != n.panel {
		t.Fatalf("debería haber fijado las claves del panel: %+v", f)
	}
	// La consola caída tampoco.
	n.caida = true
	if cambio, _ := n.b.Vuelta(ctx); cambio {
		t.Fatal("con la consola caída no cambia nada")
	}
	n.caida = false

	// La consola cambia las claves del panel por otras (una consola tomada) y firma con ellas.
	otraPub, otraPriv := claveB64(t)
	n.canal["claves"] = []string{otraPub}
	falso := firmarAviso(t, otraPriv, avisoDePrueba(nil))
	n.aviso = &falso
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil {
		t.Fatal("un aviso firmado con una clave que no fijó este actualizador no vale")
	}
	// Menos de 30 días de baja, viejo o de otro nodo: nada.
	for _, a := range []AvisoBaja{
		avisoDePrueba(func(a *AvisoBaja) { a.Baja = "2026-10-20T00:00:00Z" }),
		avisoDePrueba(func(a *AvisoBaja) { a.Emitido = "2026-11-05T06:00:00Z" }),
		avisoDePrueba(func(a *AvisoBaja) { a.Nodo = "nodo-2" }),
	} {
		f := firmarAviso(t, n.privada, a)
		n.aviso = &f
		if cambio, _ := n.b.Vuelta(ctx); cambio {
			t.Fatalf("no debería cambiar con %+v", a)
		}
	}
	if e := n.env(t); e["EDICION"] != "cloud" || e["REGISTRO_TOKEN"] != "secreto" {
		t.Fatalf("el .env no debería haber cambiado: %v", e)
	}
	if _, err := os.Stat(filepath.Join(n.dir, FicheroAntesCloud)); !os.IsNotExist(err) {
		t.Fatal("no debería haber registro del cambio")
	}
	if len(n.recibido) != 0 {
		t.Fatal("no debería haber dicho nada a la consola")
	}
}

func TestBajaCambiaUnaSolaVezYSinVuelta(t *testing.T) {
	env, claves := envCloud(t)
	n := nuevoNodoBaja(t, env)
	ctx := context.Background()
	if _, err := n.b.Vuelta(ctx); err != nil {
		t.Fatal(err)
	}
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	cambio, err := n.b.Vuelta(ctx)
	if !cambio || err != nil {
		t.Fatalf("con el aviso firmado de 30 días debería cambiar: %v %v", cambio, err)
	}
	e := n.env(t)
	if e["EDICION"] != "community" || e["REGISTRO"] != "ghcr.io" || e["REGISTRO_TOKEN"] != "" || e["REGISTRO_USUARIO"] != "" {
		t.Fatalf(".env no quedó de Community: %v", e)
	}
	if !strings.HasPrefix(e["PUBLICACION_CLAVES"], claves+",licencias:") || strings.Contains(e["PUBLICACION_CLAVES"], "cloud:") {
		t.Fatalf("las claves deberían ser las de Community más la de licencias: %q", e["PUBLICACION_CLAVES"])
	}
	// Postgres y Caddy ya no salen del registro privado (sin credencial no se descargarían): sin
	// TERCEROS, hasta que la primera versión de Community ponga la suya.
	if _, hay := e["TERCEROS"]; hay {
		t.Fatalf("TERCEROS no debería seguir en el registro de Cloud: %q", e["TERCEROS"])
	}
	if EdicionDelNodo(func(k string) string { return e[k] }) != "community" {
		t.Fatal("el nodo debería ser de Community")
	}
	antes, err := os.ReadFile(filepath.Join(n.dir, FicheroEnvAntesCloud))
	if err != nil || string(antes) != env {
		t.Fatal("debería quedar la copia del .env de antes")
	}
	a, ok := leerAntesCloud(n.dir)
	if !ok || a.Cliente != "cliente-1" || !a.Informado || a.Aviso.Aviso != bueno.Aviso {
		t.Fatalf("debería quedar el registro del cambio, informado: %+v", a)
	}
	if len(n.recibido) != 1 || n.recibido[0]["clavesCommunity"] != claves || n.recibido[0]["nodo"] != "nodo-1" {
		t.Fatalf("la consola debería saberlo, con las claves de Community y el aviso: %v", n.recibido)
	}

	// Una sola vez: otra vuelta, aunque llegue otro aviso, no toca nada.
	if cambio, _ := n.b.Vuelta(ctx); cambio {
		t.Fatal("no debería cambiar dos veces")
	}
	// Y sin vuelta: aunque alguien ponga a mano .env de Cloud otra vez, con el registro del
	// cambio presente no se repite nada ni se toca .env.
	if err := os.WriteFile(filepath.Join(n.dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if cambio, _ := n.b.Vuelta(ctx); cambio || string(mustLeer(t, filepath.Join(n.dir, ".env"))) != env {
		t.Fatal("con el registro del cambio no se vuelve a tocar nada")
	}
}

func TestBajaNoTocaUnNodoCommunity(t *testing.T) {
	n := nuevoNodoBaja(t, "EDICION=community\nREGISTRO=ghcr.io\n")
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	if cambio, err := n.b.Vuelta(context.Background()); cambio || err != nil {
		t.Fatalf("un nodo Community no cambia: %v %v", cambio, err)
	}
	if _, ok := LeerClavesFijadas(n.dir); ok {
		t.Fatal("un nodo Community no fija claves del panel")
	}
	if e := n.env(t); e["EDICION"] != "community" {
		t.Fatal("sigue siendo Community")
	}
}

func TestBajaSinClavesDeCommunityNoCambia(t *testing.T) {
	cloud, _ := claveB64(t)
	n := nuevoNodoBaja(t, "EDICION=cloud\nREGISTRO=sdejemplo.azurecr.io\nPUBLICACION_CLAVES=cloud:"+cloud+"\n")
	ctx := context.Background()
	_, _ = n.b.Vuelta(ctx)
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil || !strings.Contains(err.Error(), "Community keys") {
		t.Fatalf("sin claves de Community no puede cambiar: %v %v", cambio, err)
	}
	if n.env(t)["EDICION"] != "cloud" {
		t.Fatal("sigue en Cloud")
	}
}

func TestBajaInformaMasTardeSiLaConsolaNoContesta(t *testing.T) {
	env, _ := envCloud(t)
	n := nuevoNodoBaja(t, env)
	ctx := context.Background()
	_, _ = n.b.Vuelta(ctx)
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	// La consola cae justo después de dar el aviso: el cambio se hace y se cuenta después.
	n.b.HTTP = &http.Client{Transport: &soloGet{base: n.b.HTTP.Transport}}
	if cambio, _ := n.b.Vuelta(ctx); !cambio {
		t.Fatal("debería cambiar")
	}
	if a, _ := leerAntesCloud(n.dir); a.Informado {
		t.Fatal("no se pudo informar")
	}
	n.b.HTTP = &http.Client{Transport: n.b.HTTP.Transport.(*soloGet).base}
	if _, err := n.b.Vuelta(ctx); err != nil {
		t.Fatal(err)
	}
	if a, _ := leerAntesCloud(n.dir); !a.Informado || len(n.recibido) != 1 {
		t.Fatalf("debería haberlo contado en la vuelta siguiente: %+v %v", a, n.recibido)
	}
}

// soloGet deja pasar los GET y falla los POST (la consola que se cae a medias).
type soloGet struct{ base http.RoundTripper }

func (s *soloGet) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet {
		return nil, os.ErrDeadlineExceeded
	}
	return s.base.RoundTrip(r)
}

func mustLeer(t *testing.T, ruta string) []byte {
	t.Helper()
	b, err := os.ReadFile(ruta)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestClavesDelPanelRotanSoloConUnaVersionDeCloud(t *testing.T) {
	dir := t.TempDir()
	vieja, _ := claveB64(t)
	nueva, _ := claveB64(t)
	otroPanel, _ := claveB64(t)
	if err := guardarClavesFijadas(dir, ClavesFijadas{Nodo: "n", Cliente: "c", Claves: []string{vieja}}); err != nil {
		t.Fatal(err)
	}
	img := "@sha256:" + strings.Repeat("a", 64)
	cloud := Release{Version: "0.40.0", Servicios: map[string]string{"consola": "x.azurecr.io/c" + img}}
	community := Release{Version: "0.40.0", Servicios: map[string]string{"consola": "ghcr.io/c" + img}}

	// De otro panel (no confía en ninguna de las suyas): no la toca.
	cloud.ClavesPanel = &ClavesPanel{Claves: []string{otroPanel}}
	if c, _ := AdoptarClavesPanel(dir, cloud); c {
		t.Fatal("las claves de otro panel no valen")
	}
	// Una de Community no trae claves del panel que valgan.
	community.ClavesPanel = &ClavesPanel{Claves: []string{vieja, nueva}}
	if c, _ := AdoptarClavesPanel(dir, community); c {
		t.Fatal("una versión de Community no rota claves del panel")
	}
	cloud.ClavesPanel = &ClavesPanel{Claves: []string{vieja, nueva}}
	if c, err := AdoptarClavesPanel(dir, cloud); !c || err != nil {
		t.Fatalf("debería rotar: %v", err)
	}
	f, _ := LeerClavesFijadas(dir)
	if len(f.Claves) != 2 || f.Version != "0.40.0" {
		t.Fatalf("lista nueva: %+v", f)
	}
	// Una versión más vieja no la cambia.
	vieja2 := cloud
	vieja2.Version = "0.39.0"
	vieja2.ClavesPanel = &ClavesPanel{Claves: []string{nueva}, Reemplaza: []string{huellaDeTexto(vieja)}}
	if c, _ := AdoptarClavesPanel(dir, vieja2); c {
		t.Fatal("una versión más vieja no cambia la lista")
	}
}

func TestVersionConClavesDeCommunity(t *testing.T) {
	pub, priv := claveB64(t)
	community, _ := claveB64(t)
	img := "@sha256:" + strings.Repeat("a", 64)
	conf := LeerConfianza("cloud:"+pub, "")
	texto := func(registro, comm string) string {
		return `{"version":"0.40.0","publicada":"2026-12-01T00:00:00Z","notas":"x","servicios":{"consola":"` +
			registro + `/c` + img + `"},"confianza":{"claves":"cloud:` + pub + `,community:` + pub + `","community":"` + comm + `"}}`
	}
	if _, err := Verificar(conf, firmar(t, priv, texto("x.azurecr.io", "community:"+community))); err != nil {
		t.Fatalf("una de Cloud puede traer las claves de Community: %v", err)
	}
	if _, err := Verificar(conf, firmar(t, priv, texto("x.azurecr.io", "cloud:"+community))); err == nil {
		t.Fatal("las claves de Community solo pueden ser community o delegaciones")
	}
	confCommunity := LeerConfianza("community:"+pub, "")
	if _, err := Verificar(confCommunity, firmar(t, priv, texto("ghcr.io", "community:"+community))); err == nil ||
		!strings.Contains(err.Error(), "only a Cloud version") {
		t.Fatalf("una de Community no las trae: %v", err)
	}
}

func TestAplicarConfianzaGuardaLasClavesDeCommunity(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("EDICION=cloud\nPUBLICACION_CLAVES=a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Aplicacion{Dir: dir}
	if err := a.aplicarConfianza(Release{Confianza: &ConfianzaNueva{Claves: "cloud:k", Community: "community:c"}}); err != nil {
		t.Fatal(err)
	}
	e, _ := LeerEnv(filepath.Join(dir, ".env"))
	if e[VariableClavesCommunity] != "community:c" || e["PUBLICACION_CLAVES"] != "cloud:k" || e["EDICION"] != "cloud" {
		t.Fatalf("debería guardar las de Community sin usarlas: %v", e)
	}
}

// TERCEROS solo se quita si apunta al registro privado de Cloud: un espejo propio del cliente
// (proxy-salida.md) se queda.
func TestBajaDejaTercerosQueNoSonDeCloud(t *testing.T) {
	env, _ := envCloud(t)
	env = strings.Replace(env, "TERCEROS=sdejemplo.azurecr.io/terceros", "TERCEROS=espejo.empresa.local/terceros", 1)
	n := nuevoNodoBaja(t, env)
	ctx := context.Background()
	if _, err := n.b.Vuelta(ctx); err != nil {
		t.Fatal(err)
	}
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	if cambio, err := n.b.Vuelta(ctx); !cambio || err != nil {
		t.Fatalf("debería cambiar: %v %v", cambio, err)
	}
	if e := n.env(t); e["TERCEROS"] != "espejo.empresa.local/terceros" || e["EDICION"] != "community" {
		t.Fatalf("el espejo propio debería quedarse: %v", e)
	}
}
