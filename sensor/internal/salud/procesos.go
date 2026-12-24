// SPDX-License-Identifier: AGPL-3.0-only

package salud

import (
	"sync"
	"time"
)

// Los trabajos del sensor que se vigilan (docs/diseno/salud.md, «Procesos»).
// El bucle del sensor es uno solo: si se cuelga entero, no hay muestra y lo
// avisa el sensor sin latido. Esto cubre lo que falla por dentro mientras el
// resto sigue: pedir el plan, desplegar las trampas y contar a la consola
// cómo están.
const (
	ProcesoPlan       = "plan"
	ProcesoDespliegue = "despliegue"
	ProcesoEstado     = "estado"
)

// Proceso: cuántos segundos hace que salió bien por última vez y cuántas
// veces seguidas ha fallado desde entonces. Solo números: ni el error, que
// puede llevar rutas o direcciones de la máquina.
type Proceso struct {
	Hace   int64 `json:"hace"`
	Fallos int   `json:"fallos"`
}

type latido struct {
	bien   time.Time
	fallos int
}

// Latidos guarda, por trabajo, la última vez que salió bien. Lo apunta el
// bucle del sensor y lo lee la muestra de salud; con su cerrojo vale desde
// cualquier goroutine.
type Latidos struct {
	mu  sync.Mutex
	por map[string]*latido
}

// Empezar da por buenos los trabajos al arrancar: uno que no sale bien nunca
// avisa igual, pasado su plazo desde el arranque.
func (l *Latidos) Empezar(ahora time.Time, nombres ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.por == nil {
		l.por = map[string]*latido{}
	}
	for _, n := range nombres {
		if _, ok := l.por[n]; !ok {
			l.por[n] = &latido{bien: ahora}
		}
	}
}

func (l *Latidos) de(n string, ahora time.Time) *latido {
	if l.por == nil {
		l.por = map[string]*latido{}
	}
	x, ok := l.por[n]
	if !ok {
		x = &latido{bien: ahora}
		l.por[n] = x
	}
	return x
}

// Bien apunta que el trabajo ha salido bien ahora.
func (l *Latidos) Bien(n string, ahora time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.de(n, ahora)
	x.bien, x.fallos = ahora, 0
}

// Mal apunta un fallo más del trabajo.
func (l *Latidos) Mal(n string, ahora time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.de(n, ahora).fallos++
}

// Apuntar: Bien si err es nil y Mal si no.
func (l *Latidos) Apuntar(n string, err error, ahora time.Time) {
	if err == nil {
		l.Bien(n, ahora)
	} else {
		l.Mal(n, ahora)
	}
}

// Foto: cómo está cada trabajo ahora, para la muestra.
func (l *Latidos) Foto(ahora time.Time) map[string]Proceso {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.por) == 0 {
		return nil
	}
	r := make(map[string]Proceso, len(l.por))
	for n, x := range l.por {
		r[n] = Proceso{Hace: max(0, int64(ahora.Sub(x.bien).Seconds())), Fallos: x.fallos}
	}
	return r
}
