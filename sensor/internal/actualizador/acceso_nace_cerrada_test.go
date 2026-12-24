// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/cortafuegos"
)

// Los escenarios de testdata/acceso-consola fijan, de un lado, lo que la consola contesta
// a GET /api/actualizador/acceso para el entorno que deja el instalador (la comprueba
// apps/consola/src/lib/server/acceso-nace-cerrada.spec.ts) y, del otro, lo que este
// actualizador le pide al cortafuegos con esa respuesta: un nodo nuevo nace restringido a la
// red de la máquina y la IP desde la que se instaló; uno de antes (variable vacía) sigue
// «pendiente», sin regla.
func TestNodoNuevoNaceRestringido(t *testing.T) {
	ficheros, err := filepath.Glob("testdata/acceso-consola/*.json")
	if err != nil || len(ficheros) < 2 {
		t.Fatalf("scenarios not found: %v %v", ficheros, err)
	}
	vistos := map[string]bool{}
	for _, f := range ficheros {
		vistos[filepath.Base(f)] = true
		t.Run(filepath.Base(f), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var e struct {
				Respuesta listaConsola `json:"respuesta"`
				Entran    []string     `json:"entran"`
				NoEntran  []string     `json:"noEntran"`
				Pedido    struct {
					Abierta bool     `json:"abierta"`
					Redes   []string `json:"redes"`
				} `json:"pedido"`
			}
			if err := json.Unmarshal(b, &e); err != nil {
				t.Fatal(err)
			}
			c := &consolaFalsa{lista: e.Respuesta}
			a, pedidos := nuevoAcceso(t, c)
			if err := a.Vuelta(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(*pedidos) != 1 {
				t.Fatalf("%d launches, want 1", len(*pedidos))
			}
			p := (*pedidos)[0]
			if p.Abierta != e.Pedido.Abierta {
				t.Fatalf("Abierta = %v, want %v (%+v)", p.Abierta, e.Pedido.Abierta, p)
			}
			if !slices.Equal(p.Redes, e.Pedido.Redes) && !(len(p.Redes) == 0 && len(e.Pedido.Redes) == 0) {
				t.Fatalf("Redes = %v, want %v", p.Redes, e.Pedido.Redes)
			}
			// Cerrada: las redes que llegan al cortafuegos dejan entrar a quien dice el escenario
			// y a nadie más (la regla de DOCKER-USER sale de estas mismas redes).
			if !p.Abierta {
				v4, _, err := cortafuegos.Validar(p)
				if err != nil {
					t.Fatalf("the firewall rejects the request: %v", err)
				}
				dentro := func(ip string) bool {
					a := netip.MustParseAddr(ip)
					for _, pr := range v4 {
						if pr.Contains(a) {
							return true
						}
					}
					return false
				}
				for _, ip := range e.Entran {
					if !dentro(ip) {
						t.Errorf("%s should get in: %v", ip, v4)
					}
				}
				for _, ip := range e.NoEntran {
					if dentro(ip) {
						t.Errorf("%s should stay out: %v", ip, v4)
					}
				}
			}
			// Y la consola recibe el informe con la huella que ella dio.
			if len(c.informes) != 1 || c.informes[0]["huella"] != e.Respuesta.Huella {
				t.Fatalf("reports: %+v", c.informes)
			}
		})
	}
	for _, n := range []string{"nodo-nuevo.json", "nodo-de-antes.json"} {
		if !vistos[n] {
			t.Errorf("missing scenario %s", n)
		}
	}
}
