// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// La raíz en las versiones: el mismo vector que lee raiz.spec.ts (paquetes/canal/src/vectores/
// raiz-version.json). Sin ancla, todo va como antes; con ancla, las claves salen de la raíz que
// trae la versión, y una raíz caducada deja la versión auténtica pero no se instala.
func TestRaizEnVersionesVectorComun(t *testing.T) {
	b, err := os.ReadFile("../../../paquetes/canal/src/vectores/raiz-version.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Ahora string `json:"ahora"`
		Casos []struct {
			Nombre  string            `json:"nombre"`
			Entorno map[string]string `json:"entorno"`
			Firmada ReleaseFirmada    `json:"firmada"`
			Vale    bool              `json:"vale"`
			Vigente bool              `json:"vigente"`
		} `json:"casos"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	ahora, _ := time.Parse(time.RFC3339, v.Ahora)
	if len(v.Casos) < 10 {
		t.Fatal("faltan casos en el vector")
	}
	for _, c := range v.Casos {
		t.Run(c.Nombre, func(t *testing.T) {
			conf := ConfianzaDelEntorno(func(k string) string { return c.Entorno[k] })
			_, err := VerificarEnNodo(conf, "cloud", c.Firmada)
			if (err == nil) != c.Vale {
				t.Fatalf("vale=%v, se esperaba %v (%v)", err == nil, c.Vale, err)
			}
			if c.Vale {
				if e := RaizVigente(conf, c.Firmada, ahora); (e == nil) != c.Vigente {
					t.Fatalf("vigente=%v, se esperaba %v (%v)", e == nil, c.Vigente, e)
				}
			}
		})
	}
}

// El auxiliar: la primera versión con ancla la deja en el .env con las listas de la raíz; en un
// nodo con ancla, una raíz nueva cambia las listas, quita la de legado si la raíz ya no la trae
// y sube la versión de raíz vista. Y las dos cosas piden las dos firmas del umbral.
func TestAplicarRaizEnElEnv(t *testing.T) {
	b, _ := os.ReadFile("../../../paquetes/canal/src/vectores/raiz-version.json")
	var v struct {
		Ancla string `json:"ancla"`
		Casos []struct {
			Nombre  string            `json:"nombre"`
			Entorno map[string]string `json:"entorno"`
			Firmada ReleaseFirmada    `json:"firmada"`
		} `json:"casos"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	caso := func(n string) (map[string]string, ReleaseFirmada, Release) {
		for _, c := range v.Casos {
			if c.Nombre == n {
				var r Release
				if err := json.Unmarshal([]byte(c.Firmada.Release), &r); err != nil {
					t.Fatal(err)
				}
				return c.Entorno, c.Firmada, r
			}
		}
		t.Fatalf("no está el caso %q", n)
		return nil, ReleaseFirmada{}, Release{}
	}
	escribir := func(dir string, env map[string]string) {
		s := "EDICION=cloud\n"
		for k, x := range env {
			s += k + "=" + x + "\n"
		}
		if err := os.WriteFile(dir+"/.env", []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Sin ancla: la versión que la trae la deja puesta.
	env, f, r := caso("sin ancla: como antes")
	dir := t.TempDir()
	escribir(dir, env)
	if cambios := CambiosSensibles(r, ModoNodo, env, nil, func(string) (string, bool) { return "", false }); !contiene(cambios, "signing root") {
		t.Fatalf("poner el ancla tiene que contar como cambio sensible: %v", cambios)
	}
	a := &Aplicacion{Dir: dir}
	if err := a.aplicarConfianza(r); err != nil {
		t.Fatal(err)
	}
	nuevo, _ := LeerEnv(dir + "/.env")
	if nuevo["PUBLICACION_RAIZ"] != v.Ancla || nuevo["PUBLICACION_RAIZ_VERSION"] != "1" || !subLista(nuevo["PUBLICACION_CLAVES"], r.Confianza.Claves) {
		t.Fatalf("el ancla no ha quedado en el .env: %v", nuevo)
	}
	// A3: un nodo Cloud se queda solo con las de su edición; las de Community, aparte (D3-A).
	if strings.Contains(nuevo["PUBLICACION_CLAVES"], "community:") || !strings.Contains(nuevo[VariableClavesCommunity], "community:") {
		t.Fatalf("las listas no son las de un nodo Cloud: %v", nuevo)
	}
	if nuevo["PUBLICACION_CLAVE_PUBLICA"] != env["PUBLICACION_CLAVE_PUBLICA"] {
		t.Fatal("la raíz 1 mantiene la de legado")
	}
	if _, err := VerificarEnNodo(ConfianzaDelEntorno(func(k string) string { return nuevo[k] }), "cloud", f); err != nil {
		t.Fatalf("con el ancla puesta, la misma versión tiene que seguir valiendo: %v", err)
	}

	// Con ancla: la raíz 2 cambia las listas, quita la de legado y sube la versión.
	env2, f2, r2 := caso("rotación: claves nuevas de la raíz, no del .env")
	dir2 := t.TempDir()
	escribir(dir2, env2)
	if err := (&Aplicacion{Dir: dir2}).aplicarConfianza(r2); err != nil {
		t.Fatal(err)
	}
	nuevo2, _ := LeerEnv(dir2 + "/.env")
	if nuevo2["PUBLICACION_RAIZ_VERSION"] != "2" || mismaLista(nuevo2["PUBLICACION_CLAVES"], env2["PUBLICACION_CLAVES"]) || nuevo2["PUBLICACION_CLAVE_PUBLICA"] != "" {
		t.Fatalf("la raíz 2 no ha cambiado el .env: %v", nuevo2)
	}
	if !contiene(CambiosSensibles(r2, ModoNodo, env2, nil, func(string) (string, bool) { return "", false }), "signing root") {
		t.Fatal("una raíz de otra versión tiene que contar como cambio sensible")
	}
	// Firmada solo con k2: una firma, y el umbral pide dos.
	if err := ComprobarUmbral(ConfianzaDelEntorno(func(k string) string { return env2[k] }), r2, f2, []string{"signing root"}); err == nil {
		t.Fatal("una rotación de raíz con una sola firma de trabajo no se aplica")
	}
}

// Para herramientas/probar-raiz.sh: comprueba una versión que firmó la ceremonia con llaves
// simuladas. Sin SD_RAIZ_PRUEBA_VERSION no hace nada.
func TestRaizDeLaCeremonia(t *testing.T) {
	f := os.Getenv("SD_RAIZ_PRUEBA_VERSION")
	if f == "" {
		t.Skip("solo desde herramientas/probar-raiz.sh")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	var v ReleaseFirmada
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PUBLICACION_CLAVES":        os.Getenv("SD_RAIZ_PRUEBA_CLAVES"),
		"PUBLICACION_CLAVE_PUBLICA": os.Getenv("SD_RAIZ_PRUEBA_LEGADO"),
		"PUBLICACION_RAIZ":          os.Getenv("SD_RAIZ_PRUEBA_ANCLA"),
		"PUBLICACION_RAIZ_VERSION":  os.Getenv("SD_RAIZ_PRUEBA_RAIZ_VERSION"),
	}
	conf := ConfianzaDelEntorno(func(k string) string { return env[k] })
	_, err = VerificarEnNodo(conf, "cloud", v)
	if err == nil {
		err = RaizVigente(conf, v, time.Now())
	}
	if vale := os.Getenv("SD_RAIZ_PRUEBA_ESPERA") == "vale"; (err == nil) != vale {
		t.Fatalf("vale=%v, se esperaba %v: %v", err == nil, vale, err)
	}
}
