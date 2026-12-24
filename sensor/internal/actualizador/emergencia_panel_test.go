// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// La rotación de emergencia de las claves del panel en el actualizador: la firma de una llave
// raíz la aplica a claves-panel.json; la de la clave vieja del panel, no.

var ahoraEmergencia = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func firmarEmergencia(t *testing.T, o OrdenEmergenciaPanel, priv ed25519.PrivateKey, pub string) EmergenciaPanelFirmada {
	t.Helper()
	b, _ := json.Marshal(o)
	k, _ := ClaveVerificable(pub)
	return EmergenciaPanelFirmada{Orden: string(b), Firmas: []Firma{{Clave: Huella(k), Firma: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}}}
}

func TestEmergenciaPanel(t *testing.T) {
	casa, casaPriv := claveB64(t)
	fuera, _ := claveB64(t)
	viejo, viejoPriv := claveB64(t)
	nuevo, _ := claveB64(t)
	raiz := &RaizDeConfianza{Claves: []string{casa, fuera}, Umbral: 1}
	orden := func(emitida string) OrdenEmergenciaPanel {
		return OrdenEmergenciaPanel{Tipo: "emergencia-panel", Version: 1,
			Antes:       []string{"sugardaddy-central.azurewebsites.net"},
			ClavesPanel: &ClavesPanel{Claves: []string{nuevo}, Reemplaza: []string{huellaDeTexto(viejo)}},
			Emitida:     emitida, Caduca: "2027-01-19T00:00:00.000Z"}
	}
	dir := t.TempDir()
	if err := guardarClavesFijadas(dir, ClavesFijadas{Nodo: "n", Cliente: "c", Claves: []string{viejo}}); err != nil {
		t.Fatal(err)
	}
	claves := func() []string { c, _ := LeerClavesFijadas(dir); return c.Claves }

	// Firmada con la clave vieja del panel: no.
	if cambio, err := AplicarEmergenciaPanel(dir, raiz, firmarEmergencia(t, orden("2026-12-19T00:00:00.000Z"), viejoPriv, viejo), ahoraEmergencia); cambio || err == nil {
		t.Fatal("una orden firmada con la clave del panel no vale")
	}
	// Sin raíz en el nodo: no.
	if cambio, _ := AplicarEmergenciaPanel(dir, nil, firmarEmergencia(t, orden("2026-12-19T00:00:00.000Z"), casaPriv, casa), ahoraEmergencia); cambio {
		t.Fatal("sin raíz no hay con qué comprobarla")
	}
	// Caducada: no.
	if cambio, _ := AplicarEmergenciaPanel(dir, raiz, firmarEmergencia(t, orden("2026-12-19T00:00:00.000Z"), casaPriv, casa), time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)); cambio {
		t.Fatal("una orden caducada no vale")
	}
	if c := claves(); len(c) != 1 || c[0] != viejo {
		t.Fatalf("las claves no debían cambiar: %v", c)
	}

	// Firmada por una llave raíz, por la copia estática: sí.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+FicheroEmergenciaPanel {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(firmarEmergencia(t, orden("2026-12-19T00:00:00.000Z"), casaPriv, casa))
	}))
	defer srv.Close()
	if cambio, err := TraerEmergenciaPanel(context.Background(), srv.Client(), srv.URL, dir, raiz, ahoraEmergencia); !cambio || err != nil {
		t.Fatalf("la orden de la raíz tenía que aplicarse: %v", err)
	}
	if c := claves(); len(c) != 1 || c[0] != nuevo {
		t.Fatalf("tenía que confiar solo en la nueva: %v", c)
	}
	// Ni la misma otra vez ni una más vieja que vuelva a la clave vieja.
	atras := orden("2026-12-18T00:00:00.000Z")
	atras.ClavesPanel = &ClavesPanel{Claves: []string{viejo}, Reemplaza: []string{huellaDeTexto(nuevo)}}
	if cambio, _ := AplicarEmergenciaPanel(dir, raiz, firmarEmergencia(t, atras, casaPriv, casa), ahoraEmergencia); cambio {
		t.Fatal("una orden más vieja no vale")
	}
	// Y un aviso de baja firmado con la clave vieja ya no vale.
	if _, err := VerificarAvisoBaja(claves(), firmarAviso(t, viejoPriv, avisoDePrueba(func(a *AvisoBaja) { a.Emitido = "2026-12-19T23:30:00.000Z" })), "nodo-1", "cliente-1", ahoraEmergencia); err == nil {
		t.Fatal("el aviso de baja con la clave vieja tenía que rechazarse")
	}
}
