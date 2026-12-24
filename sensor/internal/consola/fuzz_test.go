// SPDX-License-Identifier: AGPL-3.0-only

package consola

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// FuzzCompatibilidad: las cabeceras de versión vienen de la red. Nunca un pánico, y lo que se acepta
// es lo que el formato estricto permite.
//
//	go test ./internal/consola -run xxx -fuzz FuzzCompatibilidad -fuzztime 60s
func FuzzCompatibilidad(f *testing.F) {
	for _, s := range [][2]string{{"1", "0.33.6"}, {"", ""}, {"-1", "1.2.3.4"}, {"99999999999999999999", "1.2"}, {"1\n2", "v1.2.3"}, {"０", "１.２.３"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, protocolo, minima string) {
		h := http.Header{}
		h[http.CanonicalHeaderKey(cabeceraProtocolo)] = []string{protocolo}
		h[http.CanonicalHeaderKey(cabeceraMinima)] = []string{minima}
		c := leerCompatibilidad(h)
		if c.Protocolo < 0 {
			t.Fatalf("protocolo negativo: %d", c.Protocolo)
		}
		if c.Minima != "" && (len(c.Minima) > topeCabeceraVersion || !reVersionConsola.MatchString(c.Minima)) {
			t.Fatalf("mínima fuera del formato estricto: %q", c.Minima)
		}
		_ = c.Problema(minima)
		_ = c.Problema("0.33.6")
	})
}

// FuzzContarPlan: el plan viene de la consola. contarPlan nunca da un pánico y no se deja
// esquivar: si dice que el plan cabe, el plan decodificado cabe (también con nombres de
// campo en otras mayúsculas, que encoding/json acepta).
//
//	go test ./internal/consola -run xxx -fuzz FuzzContarPlan -fuzztime 60s
func FuzzContarPlan(f *testing.F) {
	for _, s := range []string{`{}`, `{"trampas":[{},{}],"toques":[{}]}`, `{"TRAMPAS":[{}]}`, `{"senuelos":null}`,
		`{"trampas":[`, `[]`, `{"trampas":{"a":[{}]},"toques":[[],[]]}`, `{"Trampas":[{}],"trampas":[{},{}]}`, ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, cuerpo []byte) {
		if len(cuerpo) > 1<<20 {
			return
		}
		if contarPlan(cuerpo) != nil {
			return
		}
		var p plan.Plan
		if json.Unmarshal(cuerpo, &p) != nil {
			return
		}
		if len(p.Trampas) > TopeTrampasPlan || len(p.Senuelos) > TopeTrampasPlan || len(p.Toques) > TopeToquesPlan {
			t.Fatalf("contarPlan dejó pasar %d trampas, %d señuelos y %d toques", len(p.Trampas), len(p.Senuelos), len(p.Toques))
		}
	})
}
