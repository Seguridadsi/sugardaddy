// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package conexiones

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
)

const (
	netlinkNetfilter = 12
	ipctnlMsgCtGet   = 1
	nlmFRequest      = 0x1
	nlmFDump         = 0x300
	// Lo que se lee como mucho de la tabla: en una máquina con muchísimas conexiones,
	// pasado esto se para (las que faltan no se confirman, nunca al revés).
	maxConexiones = 1 << 18
)

// volcarNetlink pide la tabla entera al núcleo por ctnetlink (hace falta NET_ADMIN en
// la red de la máquina). Sin permiso o sin el módulo, ErrNoAccesible.
func volcarNetlink() ([]conexion, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAccesible, err)
	}
	defer syscall.Close(fd)
	tv := syscall.Timeval{Sec: 10}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAccesible, err)
	}
	pet := make([]byte, 20)
	binary.NativeEndian.PutUint32(pet[0:], 20)
	binary.NativeEndian.PutUint16(pet[4:], nfnlSubsysCtnetlink<<8|ipctnlMsgCtGet)
	binary.NativeEndian.PutUint16(pet[6:], nlmFRequest|nlmFDump)
	binary.NativeEndian.PutUint32(pet[8:], 1)
	// nfgenmsg: familia AF_UNSPEC (IPv4 e IPv6), versión 0, res_id 0.
	if err := syscall.Sendto(fd, pet, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAccesible, err)
	}
	buf := make([]byte, 1<<16)
	var cs []conexion
	for len(cs) < maxConexiones {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, err
		}
		var fin bool
		cs, fin, err = parsearMensajes(buf[:n], cs)
		if err != nil {
			// EPERM, ENOENT (sin nf_conntrack_netlink)…: no se puede leer.
			return nil, fmt.Errorf("%w: %v", ErrNoAccesible, err)
		}
		if fin {
			return cs, nil
		}
	}
	return cs, nil
}

// volcarProc lee /proc/net/nf_conntrack (en los núcleos que aún lo tienen).
func volcarProc() ([]conexion, error) {
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAccesible, err)
	}
	defer f.Close()
	return parsearProc(f)
}
