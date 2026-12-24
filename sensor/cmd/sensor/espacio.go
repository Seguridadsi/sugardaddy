// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"log/slog"
	"syscall"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// Red de seguridad del espacio de las trampas (docs/diseno/espacio-trampas.md,
// paso 4, opción C): la prueba de espacio lleno impide publicar una trampa que
// no limpia lo suyo, pero no cubre las de terceros ni un fallo que el banco no
// vio. El /tmp de una trampa es un tmpfs que el sensor no puede ver; su disco
// propio, con sus registros y sus carpetas escribibles, sí. El sensor lo mide
// cada cadaEspacio y, por encima de llenoDisco, lo dice en la consola (la
// trampa queda degradada) hasta que baja de vacioDisco. No la para ni borra
// nada: lo que hay en el disco es de la trampa y puede ser lo que se investiga.
var (
	cadaEspacio = 5 * time.Minute
	llenoDisco  = 0.90
	vacioDisco  = 0.80
)

// usoDisco da lo usado y el total del sistema de ficheros de dir (variable para las pruebas).
var usoDisco = func(dir string) (usado, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	total = int64(st.Blocks) * int64(st.Bsize)
	return total - int64(st.Bavail)*int64(st.Bsize), total, nil
}

// discoMontado dice si la trampa tiene su disco propio montado (variable para las pruebas).
var discoMontado = discos.Montado

// vigilarEspacio pone en s.opc.DiscoLleno el aviso de cada trampa del plan con
// su disco casi lleno; el siguiente Aplicar lo manda con su estado.
func (s *sensor) vigilarEspacio() {
	if s.plan == nil || s.opc.Datos == "" {
		return
	}
	antes := s.opc.DiscoLleno
	avisos := map[string]string{}
	for _, sp := range s.plan.Trampas {
		if sp.Manifiesto.Contenedor == nil {
			continue
		}
		dir := discos.Dir(s.opc.Datos, sp.ID)
		if !discoMontado(dir) {
			continue
		}
		usado, total, err := usoDisco(dir)
		if err != nil || total <= 0 {
			continue
		}
		parte := float64(usado) / float64(total)
		_, yaLleno := antes[sp.ID]
		if parte < llenoDisco && !(yaLleno && parte >= vacioDisco) {
			continue
		}
		avisos[sp.ID] = fmt.Sprintf("its own disk is %d%% full (%d of %d MB): it may stop saving files or logs",
			int(parte*100+0.5), usado>>20, total>>20)
		if !yaLleno {
			slog.Warn("decoy disk almost full", "trampa", sp.ID, "usado", usado, "total", total)
		}
	}
	for id := range antes {
		if _, sigue := avisos[id]; !sigue {
			slog.Info("decoy disk has room again", "trampa", id)
		}
	}
	if len(avisos) == 0 {
		avisos = nil
	}
	s.opc.DiscoLleno = avisos
}
