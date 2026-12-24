// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package conexiones

// Fuera de Linux (el banco de desarrollo en un Mac) no hay conntrack: nada se confirma.
func volcarNetlink() ([]conexion, error) { return nil, ErrNoAccesible }

func volcarProc() ([]conexion, error) { return nil, ErrNoAccesible }
