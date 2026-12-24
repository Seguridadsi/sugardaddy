// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package salud

// disco: en esta plataforma el sensor no mide su disco.
func disco(string) *Capacidad { return nil }
