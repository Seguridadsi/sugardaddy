// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package actualizador

import (
	"os"
	"syscall"
)

func inodoDe(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}
