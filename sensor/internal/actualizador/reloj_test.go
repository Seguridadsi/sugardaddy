// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Una carpeta de nodo con su .env (las claves de las marcas) y la marca firmada del vector.
func carpetaConMarca(t *testing.T) (string, vectorMarca, time.Time) {
	t.Helper()
	v, ahora := leerVectorMarca(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("PUBLICACION_MARCAS="+v.Marcas+"\nEDICION=cloud\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _ := jsonCompacto(v.ConMarcas)
	if err := os.WriteFile(filepath.Join(dir, FicheroMarca), m, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, v, ahora
}

// Un reloj que va por detrás (pila agotada, NTP falso, instantánea vieja) se sube hasta la
// última marca firmada que ha visto el nodo: con el reloj en 2001 una raíz caducada no vale.
func TestUnRelojPorDetrasSeSubeHastaLaUltimaMarcaFirmada(t *testing.T) {
	dir, v, ahora := carpetaConMarca(t)
	marca, err := VerificarMarca(ConfianzaDelEntorno(func(string) string { return "" }), LeerClavesMarca(v.Marcas), "cloud", v.ConMarcas, ahora)
	if err != nil {
		t.Fatal(err)
	}
	emitida, _, _ := marca.Marca.fechas()

	pasado := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := RelojFiable(dir, pasado); !got.Equal(emitida) {
		t.Fatalf("el reloj de 2001 debería subir a la emisión de la marca (%s): %s", emitida, got)
	}
	// Un reloj que va por delante, o igual, no se toca (no hay forma de saber que sobra).
	futuro := emitida.Add(400 * 24 * time.Hour)
	if got := RelojFiable(dir, futuro); !got.Equal(futuro) {
		t.Fatalf("un reloj por delante se deja como está: %s", got)
	}
	if got := RelojFiable(dir, emitida); !got.Equal(emitida) {
		t.Fatalf("igual: %s", got)
	}
}

func TestSinMarcaValidaElRelojSeQuedaComoEsta(t *testing.T) {
	pasado := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	// Sin marca.json.
	if got := RelojFiable(t.TempDir(), pasado); !got.Equal(pasado) {
		t.Fatalf("sin marca: %s", got)
	}
	dir, v, _ := carpetaConMarca(t)
	// Marca con la firma rota: ni se mira su fecha (quien la escribió no es SeguridadSI).
	f := v.ConMarcas
	f.Marca = strings.Replace(f.Marca, `"2`, `"9`, 1)
	m, _ := jsonCompacto(f)
	_ = os.WriteFile(filepath.Join(dir, FicheroMarca), m, 0o644)
	if got := RelojFiable(dir, pasado); !got.Equal(pasado) {
		t.Fatalf("marca con la firma rota: %s", got)
	}
	// Basura, y un fichero enorme.
	_ = os.WriteFile(filepath.Join(dir, FicheroMarca), []byte("{no es json"), 0o644)
	if got := RelojFiable(dir, pasado); !got.Equal(pasado) {
		t.Fatalf("basura: %s", got)
	}
	_ = os.WriteFile(filepath.Join(dir, FicheroMarca), []byte(strings.Repeat("x", 200<<10)), 0o644)
	if got := RelojFiable(dir, pasado); !got.Equal(pasado) {
		t.Fatalf("enorme: %s", got)
	}
	// Con las claves del .env cambiadas por otras, la marca de verdad ya no vale.
	dir2, _, _ := carpetaConMarca(t)
	_ = os.WriteFile(filepath.Join(dir2, ".env"), []byte("PUBLICACION_MARCAS=\n"), 0o600)
	if got := RelojFiable(dir2, pasado); !got.Equal(pasado) {
		t.Fatalf("sin claves de marca: %s", got)
	}
}

// Con el reloj en el pasado, el vigía rechazaba cada marca como «del futuro» y el nodo se
// quedaba sin marca; con el reloj corregido la acepta.
func TestElVigiaConElRelojCorregidoAceptaLaMarca(t *testing.T) {
	dir, v, _ := carpetaConMarca(t)
	pasado := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	conf := ConfianzaDelEntorno(func(string) string { return "" })
	if _, err := VerificarMarca(conf, LeerClavesMarca(v.Marcas), "cloud", v.ConMarcas, pasado); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("con el reloj en 2001 la marca sería «del futuro»: %v", err)
	}
	if _, err := VerificarMarca(conf, LeerClavesMarca(v.Marcas), "cloud", v.ConMarcas, RelojFiable(dir, pasado)); err != nil {
		t.Fatalf("con el reloj corregido vale: %v", err)
	}
}

func jsonCompacto(v any) ([]byte, error) { return json.Marshal(v) }
