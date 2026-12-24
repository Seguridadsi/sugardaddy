// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package actualizador

import "syscall"

func umaskPara(m int) int { return syscall.Umask(m) }
