//go:build unix

package actualizador

import "syscall"

func umaskPara(m int) int { return syscall.Umask(m) }
