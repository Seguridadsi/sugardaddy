// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Un sensor remoto sigue a su nodo (D3-A): por la ruta de los sensores, con las claves del panel
// que fijó él, y solo con el aviso firmado con el que el nodo ya pasó a Community. Ni una firma
// mala, ni un 401, ni la consola caída lo cambian; nunca vuelve a Cloud.

func nuevoRemotoBaja(t *testing.T, env string) *nodoBaja {
	t.Helper()
	n := nuevoNodoBaja(t, env)
	n.b.Remoto = true
	return n
}

func envRemotoCloud(t *testing.T) (string, string) {
	t.Helper()
	cloud, _ := claveB64(t)
	licencias, _ := claveB64(t)
	community, _ := claveB64(t)
	claves := "community:" + community
	return "SENSOR_ID=s-1\nCONSOLA_URL=https://consola.ejemplo\nSUGARDADDY_TOKEN=tok\n" +
		"EDICION=cloud\nREGISTRO=sdejemplo.azurecr.io\nREGISTRO_USUARIO=sensor\nREGISTRO_TOKEN=secreto\n" +
		"PUBLICACION_CLAVES=cloud:" + cloud + ",licencias:" + licencias + "\n" +
		VariableClavesCommunity + "=" + claves + "\n", claves
}

func TestBajaRemotaPreguntaPorLaRutaDeLosSensores(t *testing.T) {
	if (&Baja{Remoto: true}).ruta() != "/api/sensor/baja" || (&Baja{}).ruta() != "/api/actualizador/baja" {
		t.Fatal("el sensor remoto pregunta por /api/sensor/baja y el nodo por /api/actualizador/baja")
	}
}

func TestBajaRemotaCambiaConElAvisoDelNodo(t *testing.T) {
	env, claves := envRemotoCloud(t)
	n := nuevoRemotoBaja(t, env)
	ctx := context.Background()
	// Antes de que el nodo pase: fija las claves del panel y nada más.
	if cambio, err := n.b.Vuelta(ctx); cambio || err != nil {
		t.Fatalf("sin aviso no cambia nada: %v %v", cambio, err)
	}
	if f, ok := LeerClavesFijadas(n.dir); !ok || f.Nodo != "nodo-1" || f.Claves[0] != n.panel {
		t.Fatalf("debería haber fijado las claves del panel: %+v", f)
	}
	// El aviso con el que pasó el nodo, días después de emitirse (el sensor estuvo apagado):
	// al nodo ya no le valdría, al sensor remoto sí.
	n.b.Ahora = func() time.Time { return ahoraBaja.Add(9 * 24 * time.Hour) }
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	cambio, err := n.b.Vuelta(ctx)
	if !cambio || err != nil {
		t.Fatalf("con el aviso firmado del nodo debería cambiar: %v %v", cambio, err)
	}
	e := n.env(t)
	if e["EDICION"] != "community" || e["REGISTRO"] != "ghcr.io" || e["REGISTRO_TOKEN"] != "" || e["REGISTRO_USUARIO"] != "" {
		t.Fatalf(".env no quedó de Community: %v", e)
	}
	if !strings.HasPrefix(e["PUBLICACION_CLAVES"], claves+",licencias:") || strings.Contains(e["PUBLICACION_CLAVES"], "cloud:") {
		t.Fatalf("las claves deberían ser las de Community más la de licencias: %q", e["PUBLICACION_CLAVES"])
	}
	// Lo suyo se queda: su token y su consola.
	if e["SUGARDADDY_TOKEN"] != "tok" || e["CONSOLA_URL"] != "https://consola.ejemplo" || e["SENSOR_ID"] != "s-1" {
		t.Fatalf("el token y la consola del sensor no se tocan: %v", e)
	}
	if antes, err := os.ReadFile(filepath.Join(n.dir, FicheroEnvAntesCloud)); err != nil || string(antes) != env {
		t.Fatal("debería quedar la copia del .env de antes")
	}
	if a, ok := leerAntesCloud(n.dir); !ok || !a.Informado || a.Aviso.Aviso != bueno.Aviso {
		t.Fatalf("debería quedar el registro del cambio, informado: %+v", a)
	}
	if len(n.recibido) != 1 || n.recibido[0]["nodo"] != "nodo-1" {
		t.Fatalf("la consola debería saberlo: %v", n.recibido)
	}
	// Una sola vez y sin vuelta: el .env de Cloud puesto a mano no se vuelve a tocar.
	if err := os.WriteFile(filepath.Join(n.dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if cambio, _ := n.b.Vuelta(ctx); cambio || string(mustLeer(t, filepath.Join(n.dir, ".env"))) != env {
		t.Fatal("con el registro del cambio no se vuelve a tocar nada")
	}
}

func TestBajaRemotaNoCambiaSinAvisoBueno(t *testing.T) {
	env, _ := envRemotoCloud(t)
	n := nuevoRemotoBaja(t, env)
	ctx := context.Background()
	if _, err := n.b.Vuelta(ctx); err != nil {
		t.Fatal(err)
	}
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))

	// Un 401 de la consola: error, nada cambia.
	n.aviso = &bueno
	n.noAutorizado = true
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil {
		t.Fatalf("un 401 no cambia nada: %v %v", cambio, err)
	}
	n.noAutorizado = false
	// La consola caída: tampoco.
	n.caida = true
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil {
		t.Fatalf("con la consola caída no cambia nada: %v %v", cambio, err)
	}
	n.caida = false

	_, otra := claveB64(t)
	for nombre, f := range map[string]AvisoBajaFirmado{
		"firmado con otra clave": firmarAviso(t, otra, avisoDePrueba(nil)),
		"sin firma":              {Aviso: bueno.Aviso},
		"de otro nodo":           firmarAviso(t, n.privada, avisoDePrueba(func(a *AvisoBaja) { a.Nodo = "nodo-2" })),
		"de otro cliente":        firmarAviso(t, n.privada, avisoDePrueba(func(a *AvisoBaja) { a.Cliente = "cliente-2" })),
		"con menos de 30 días":   firmarAviso(t, n.privada, avisoDePrueba(func(a *AvisoBaja) { a.Baja = "2026-10-20T00:00:00Z" })),
		"del futuro":             firmarAviso(t, n.privada, avisoDePrueba(func(a *AvisoBaja) { a.Emitido = "2026-11-05T14:00:00Z" })),
	} {
		f := f
		n.aviso = &f
		if cambio, _ := n.b.Vuelta(ctx); cambio {
			t.Fatalf("%s: no debería cambiar", nombre)
		}
	}
	// La consola cambia las claves del panel por otras y firma con ellas: no vale (las fijó él).
	otraPub, otraPriv := claveB64(t)
	n.canal["claves"] = []string{otraPub}
	falso := firmarAviso(t, otraPriv, avisoDePrueba(nil))
	n.aviso = &falso
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil {
		t.Fatal("un aviso firmado con una clave que no fijó este actualizador no vale")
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

// Nunca de Community a Cloud: un sensor remoto de Community no hace nada con ningún aviso.
func TestBajaRemotaNuncaVuelveACloud(t *testing.T) {
	n := nuevoRemotoBaja(t, "EDICION=community\nREGISTRO=ghcr.io\n")
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	if cambio, err := n.b.Vuelta(context.Background()); cambio || err != nil {
		t.Fatalf("un sensor Community no cambia: %v %v", cambio, err)
	}
	if e := n.env(t); e["EDICION"] != "community" || e["REGISTRO"] != "ghcr.io" {
		t.Fatalf("sigue siendo Community: %v", e)
	}
	if _, ok := LeerClavesFijadas(n.dir); ok {
		t.Fatal("un sensor Community no fija claves del panel")
	}
}

func TestBajaRemotaSinClavesDeCommunityNoCambia(t *testing.T) {
	cloud, _ := claveB64(t)
	n := nuevoRemotoBaja(t, "EDICION=cloud\nREGISTRO=sdejemplo.azurecr.io\nPUBLICACION_CLAVES=cloud:"+cloud+"\n")
	ctx := context.Background()
	_, _ = n.b.Vuelta(ctx)
	bueno := firmarAviso(t, n.privada, avisoDePrueba(nil))
	n.aviso = &bueno
	if cambio, err := n.b.Vuelta(ctx); cambio || err == nil || !strings.Contains(err.Error(), "Community keys") {
		t.Fatalf("sin claves de Community (las trae una versión de Cloud firmada) no cambia: %v %v", cambio, err)
	}
}

func TestVerificarAvisoBajaDelNodo(t *testing.T) {
	pub, priv := claveB64(t)
	f := firmarAviso(t, priv, avisoDePrueba(nil))
	// Semanas después sigue valiendo para el sensor remoto; para el nodo, no.
	if _, err := VerificarAvisoBajaDelNodo([]string{pub}, f, "nodo-1", "cliente-1", ahoraBaja.Add(40*24*time.Hour)); err != nil {
		t.Fatalf("el aviso del nodo no caduca para el sensor remoto: %v", err)
	}
	if _, err := VerificarAvisoBaja([]string{pub}, f, "nodo-1", "cliente-1", ahoraBaja.Add(40*24*time.Hour)); err == nil {
		t.Fatal("para el nodo sí caduca")
	}
	// Uno del futuro (más que el margen) no vale.
	if _, err := VerificarAvisoBajaDelNodo([]string{pub}, f, "nodo-1", "cliente-1", ahoraBaja.Add(-3*time.Hour)); err == nil {
		t.Fatal("uno del futuro no vale")
	}
}
