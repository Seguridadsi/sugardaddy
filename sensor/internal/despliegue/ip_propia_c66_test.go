// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"net/netip"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// C66 (auditoría 2026-11-27): un vecino que contesta tarde a cada sondeo no para la vuelta
// de Aplicar más de su presupuesto, sumadas todas las trampas; lo que no cabe sigue en la
// vuelta siguiente por la misma candidata, y ningún sondeo espera menos de lo suyo.
func TestSondeoConPresupuestoPorVuelta(t *testing.T) {
	o := opcionesPropias(t, "10.0.0.0/24")
	t.Cleanup(func() { limiteSondeo = time.Time{} })
	addrsDelAnfitrion = addrsMentira("192.168.1.5")
	var sondeos int
	sondeoLibre = func(_ string, _ netip.Addr, espera time.Duration) (bool, error) {
		if espera < esperaSondeo {
			t.Errorf("un sondeo con menos espera de la suya: %v", espera)
		}
		sondeos++
		time.Sleep(1500 * time.Millisecond) // contesta tarde: ocupada
		return false, nil
	}
	// Quedan 4 s: cabe un sondeo (3 s); tras él quedan 2,5 s y no se empieza otro.
	empezarVueltaSondeo(time.Now().Add(4*time.Second - presupuestoSondeoVuelta))
	inicio := time.Now()
	for _, id := range []string{"t1", "t2", "t3"} {
		if _, err := IPPropia(o, plan.TrampaPlan{ID: id}); err == nil {
			t.Fatalf("%s: con todo ocupado no hay IP", id)
		}
	}
	if sondeos != 1 || time.Since(inicio) > 4*time.Second {
		t.Fatalf("%d sondeos en %v: el presupuesto de la vuelta no se respeta", sondeos, time.Since(inicio))
	}
	// La vuelta siguiente sigue: t3, que no llegó a sondear, sondea ahora.
	muIP.Lock()
	_, sigue := ipsPropias.siguiente["t3"]
	muIP.Unlock()
	if !sigue {
		t.Fatal("la trampa sin tiempo sigue en la vuelta siguiente por donde iba")
	}
}
