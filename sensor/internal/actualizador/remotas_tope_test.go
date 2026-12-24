// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/copias"
)

// destinoSinFin es un almacenamiento que el panel (comprometido) ha apuntado a un
// servidor que no deja de mandar bytes. Escribe hasta límite para que la prueba acabe
// aunque el actualizador no ponga tope.
type destinoSinFin struct {
	copias.Carpeta
	limite    int64
	bajadas   map[string]int64
	tamBuena  int64
	nombreBue string
}

func (d *destinoSinFin) Bajar(_ context.Context, nombre string, w io.Writer) error {
	if d.bajadas == nil {
		d.bajadas = map[string]int64{}
	}
	tam := d.limite
	if nombre == d.nombreBue {
		tam = d.tamBuena
	}
	trozo := []byte(strings.Repeat("x", 64<<10))
	for d.bajadas[nombre] < tam {
		n := min(int64(len(trozo)), tam-d.bajadas[nombre])
		m, err := w.Write(trozo[:n])
		d.bajadas[nombre] += int64(m)
		if err != nil {
			return err
		}
	}
	return nil
}

// Una copia que no deja de llegar no llena el disco del nodo (probar la baja a un
// fichero) ni su memoria (la firma se baja a un búfer): se corta en lo que dijo el
// listado y en 64 KiB (revisión del 2026-12-05).
func TestProbarCortaLoQueNoDejaDeLlegar(t *testing.T) {
	const nombre = "sugardaddy-20261205-010203.tar.age"
	d := &destinoSinFin{limite: 256 << 20}
	c := &CopiasFuera{Local: t.TempDir()}
	r := c.probar(context.Background(), d, []copias.Remota{{Nombre: nombre, Bytes: 10 << 10}}, estadoRemotas{})
	if r.Resultado != copias.PruebaFallo {
		t.Fatalf("a download longer than the listing said passed: %+v", r)
	}
	if d.bajadas[nombre] > 10<<10+1<<20 {
		t.Fatalf("%d bytes written to disk for a backup listed with 10 KiB", d.bajadas[nombre])
	}
	// Ahora la copia es de verdad del tamaño dicho y lo que no acaba es la firma.
	d = &destinoSinFin{limite: 256 << 20, tamBuena: 10 << 10, nombreBue: nombre}
	_ = c.probar(context.Background(), d, []copias.Remota{{Nombre: nombre, Bytes: 10 << 10}}, estadoRemotas{})
	if f := d.bajadas[nombre+copias.SufijoFirma]; f > 64<<10+(64<<10) {
		t.Fatalf("%d bytes of signature kept in memory", f)
	}
}
