// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package main

// libreEn: en esta plataforma el sensor no sabe cuánto disco libre queda.
func libreEn(string) (int64, bool) { return 0, false }
