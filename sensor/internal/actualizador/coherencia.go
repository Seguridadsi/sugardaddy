// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Coherencia entre cabezas del registro de transparencia (docs/diseno/firmas-raiz.md §4).
//
// Cada marca de tiempo lleva la cabeza del registro de ese momento. Un registro solo de añadir
// no puede encoger ni cambiar de raíz con el mismo tamaño: si dos marcas firmadas, ordenadas
// por su fecha de emisión, dicen lo contrario, o el registro se ha bifurcado (quien firma ha
// enseñado dos registros distintos) o una de las dos copias miente. El nodo no puede decidir
// cuál, pero sí avisar, y no dar por comprobada una versión con cabezas que no encajan.
//
// Aquí solo se miran las dos señales baratas que no necesitan bajar el registro entero: tamaño
// que no baja y misma raíz con el mismo tamaño. La prueba de consistencia de RFC 6962 para
// tamaños distintos (ConsistenciaIncoherente) necesita que quien publica sirva la prueba.

import (
	"encoding/hex"
	"fmt"
)

// CabezasIncoherentes dice por qué dos marcas verificadas no pueden ser del mismo registro, o
// vacío si encajan (o si alguna no lleva cabeza).
func CabezasIncoherentes(a, b *MarcaVista) string {
	if a == nil || b == nil || a.Marca.Registro == nil || b.Marca.Registro == nil {
		return ""
	}
	ea, _, erra := a.Marca.fechas()
	eb, _, errb := b.Marca.fechas()
	if erra != nil || errb != nil {
		return ""
	}
	ra, rb := *a.Marca.Registro, *b.Marca.Registro
	if ra.Tamano == rb.Tamano && ra.Raiz != rb.Raiz {
		return fmt.Sprintf("two timestamps (%s and %s) give a different log root for the same size (%d entries): the log has forked", a.Origen, b.Origen, ra.Tamano)
	}
	// La más nueva no puede tener menos entradas que la vieja.
	viejaT, nuevaT, viejaO, nuevaO := ra.Tamano, rb.Tamano, a.Origen, b.Origen
	if eb.Before(ea) {
		viejaT, nuevaT, viejaO, nuevaO = rb.Tamano, ra.Tamano, b.Origen, a.Origen
	} else if eb.Equal(ea) {
		return ""
	}
	if nuevaT < viejaT {
		return fmt.Sprintf("the newer timestamp (%s) has a smaller log (%d entries) than the older one (%s, %d entries): the log shrank", nuevaO, nuevaT, viejaO, viejaT)
	}
	return ""
}

// ConsistenciaIncoherente dice si una cabeza más nueva reescribe la historia de la vieja: con la
// prueba de RFC 6962 entre las dos (consistencia.go), "" si la nueva extiende a la vieja. La
// prueba la sirve quien publica el registro (docs/diseno/transparencia-consistencia.md); el nodo
// que no la tenga no la llama y lo trata como «sin prueba», no como fallo.
func ConsistenciaIncoherente(vieja, nueva CabezaRegistro, prueba []string) string {
	if !vieja.valida() || !nueva.valida() {
		return ""
	}
	rv, _ := hex.DecodeString(vieja.Raiz)
	rn, _ := hex.DecodeString(nueva.Raiz)
	ruta := make([][]byte, len(prueba))
	for i, h := range prueba {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return fmt.Sprintf("the consistency proof between %d and %d entries is malformed", vieja.Tamano, nueva.Tamano)
		}
		ruta[i] = b
	}
	if !Consistente(vieja.Tamano, nueva.Tamano, rv, rn, ruta) {
		return fmt.Sprintf("the log was rewritten: the head of %d entries is not a prefix of the head of %d entries", vieja.Tamano, nueva.Tamano)
	}
	return ""
}

// revisarCoherencia mira todas las parejas de las marcas que se tienen y devuelve el primer
// fallo. Se guarda para que no se instale con cabezas que no encajan y para decirlo a la consola.
func (v *Vigia) revisarCoherencia(ms ...*MarcaVista) {
	var motivo string
	for i := 0; i < len(ms) && motivo == ""; i++ {
		for j := i + 1; j < len(ms) && motivo == ""; j++ {
			motivo = CabezasIncoherentes(ms[i], ms[j])
		}
	}
	if motivo != "" && motivo != v.incoherencia {
		v.log("transparency log heads do not agree", "motivo", motivo)
	}
	// Se recalcula en cada vuelta con lo que las copias sirven en ese momento.
	v.incoherencia = motivo
}
