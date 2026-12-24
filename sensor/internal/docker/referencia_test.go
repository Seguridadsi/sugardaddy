// SPDX-License-Identifier: AGPL-3.0-only

package docker

import (
	"strings"
	"testing"
)

func TestReferenciaValida(t *testing.T) {
	d := strings.Repeat("ab", 32)
	for _, bien := range []string{
		"redis",
		"redis:7",
		"sugardaddy-trampa-ssh:0.1.2",
		"ghcr.io/seguridadsi/sugardaddy-trampa-ssh@sha256:" + d,
		"ghcr.io/seguridadsi/sugardaddy-trampa-ssh:0.1.2@sha256:" + d,
		"localhost:5000/a/b_c__d-e.f:etiqueta_1.2-3",
		"ghcr.io/org/imagen",
		"sha256:" + d,
	} {
		if !ReferenciaValida(bien) {
			t.Errorf("%q tenía que valer", bien)
		}
	}
	for _, mal := range []string{
		"",
		"--privileged",
		"-v/:/host",
		"redis --privileged",
		"redis:7 ",
		"Redis",
		"a/../b",
		"a//b",
		"redis?fromSrc=x",
		"redis#x",
		"redis:7\nx",
		"redis@sha256:1",
		"redis@sha256:" + d + "/../x",
		"redis:" + strings.Repeat("a", 129),
		"/redis",
		"redis/",
		strings.Repeat("a", 513),
	} {
		if ReferenciaValida(mal) {
			t.Errorf("%q no tenía que valer", mal)
		}
	}
}
