// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package main

import "os"

func ocupado(fi os.FileInfo) int64 { return fi.Size() }
