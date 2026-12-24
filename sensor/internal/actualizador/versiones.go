// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// EscribirVersiones deja en el versiones.env del compose las imágenes que
// están corriendo, para que compose y el nodo no se lleven la contraria.
// Con configuracion, apunta también que la configuración firmada de esa
// versión está aplicada. Escribe en un temporal, lo sincroniza y lo renombra: o queda el
// fichero viejo o el nuevo (escribirAtomicoEn).
func EscribirVersiones(ruta string, r Release, configuracion bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by the updater after installing a version. Do not edit by hand.\nSUGARDADDY_VERSION=%s\n", r.Version)
	nombres := make([]string, 0, len(r.Servicios))
	for s := range r.Servicios {
		nombres = append(nombres, s)
	}
	sort.Strings(nombres)
	for _, s := range nombres {
		fmt.Fprintf(&b, "%s_IMAGEN=%s\n", strings.ToUpper(strings.ReplaceAll(s, "-", "_")), r.Servicios[s])
	}
	if r.Actualizador != "" {
		fmt.Fprintf(&b, "ACTUALIZADOR_IMAGEN=%s\n", r.Actualizador)
	}
	if configuracion {
		fmt.Fprintf(&b, "SUGARDADDY_CONFIGURACION=%s\n", r.Version)
	}
	return escribirAtomicoEn(ruta, filepath.Join(filepath.Dir(ruta), ".versiones.env.tmp"), []byte(b.String()), 0o644)
}

// VersionInstalada lee SUGARDADDY_VERSION de un versiones.env; "" si no hay.
func VersionInstalada(ruta string) string { return valorDe(ruta, "SUGARDADDY_VERSION") }

// VueltaAtras dice si una versión firmada es más antigua que la instalada. Una
// así no se aplica: la firma es auténtica, pero volver a componentes viejos
// (que tienen el socket de Docker) reabriría fallos ya corregidos, y la consola,
// que es quien entrega la versión, no basta como guarda. Sin versión instalada
// conocida no se impide nada; la misma versión sí se puede volver a aplicar.
func VueltaAtras(instalada, nueva string) bool {
	return instalada != "" && docker.CompararVersiones(nueva, instalada) < 0
}

// ConfiguracionAplicada lee de qué versión es la configuración aplicada; "" si ninguna (0.11 o anterior).
func ConfiguracionAplicada(ruta string) string { return valorDe(ruta, "SUGARDADDY_CONFIGURACION") }

func valorDe(ruta, clave string) string {
	b, err := leerFicheroNormal(ruta, topeFicheroEstado)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), clave+"="); ok {
			return v
		}
	}
	return ""
}
