// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/cortafuegos"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// TestEstrictoDeVerdad no corre en «go test ./...»: lo lanza
// herramientas/probar-cortafuegos-anfitrion.sh dentro de su Docker de verdad, con
// SD_ESTRICTO_SOCKET (el socket), SD_ESTRICTO_BASE (el estado sin lo que sale de
// Docker) y SD_ESTRICTO_SALIDA (dónde deja el estado entero). Así los publicados, los
// puentes del nodo (S-02) y las IP propias de las trampas (S-01) salen del mismo código
// que usa el actualizador, contra redes bridge, macvlan e ipvlan de verdad.
func TestEstrictoDeVerdad(t *testing.T) {
	socket := os.Getenv("SD_ESTRICTO_SOCKET")
	if socket == "" {
		t.Skip("solo dentro de herramientas/probar-cortafuegos-anfitrion.sh")
	}
	var est cortafuegos.Estricto
	if err := json.Unmarshal([]byte(os.Getenv("SD_ESTRICTO_BASE")), &est); err != nil {
		t.Fatal(err)
	}
	e := &EstrictoNodo{Docker: docker.Nuevo(socket)}
	ctx := context.Background()
	pub, err := e.publicadosDocker(ctx)
	if err != nil {
		t.Fatal(err)
	}
	puentes, propias, err := e.redesDocker(ctx)
	if err != nil {
		t.Fatal(err)
	}
	est.Publicados, est.Puentes, est.TrampasPropias = pub, puentes, propias
	if err := cortafuegos.ValidarEstricto(est); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(est)
	if err := os.WriteFile(os.Getenv("SD_ESTRICTO_SALIDA"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}
