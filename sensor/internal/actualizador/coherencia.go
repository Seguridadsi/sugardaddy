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
// tamaños distintos pide el registro completo y queda fuera.

import "fmt"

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
