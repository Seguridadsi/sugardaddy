// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func pemDeCA(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "raiz"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// S-06 (auditoría del 2026-11-24): raizDeCA abre una vez sin seguir enlaces y mira y lee
// ese mismo descriptor: ni un enlace, ni un FIFO (que no la deja colgada), ni un fichero
// de más de 64 KiB.
func TestRaizDeCASoloUnFicheroNormal(t *testing.T) {
	dir := t.TempDir()
	buena := filepath.Join(dir, "ca-raiz.crt")
	p := pemDeCA(t)
	if err := os.WriteFile(buena, p, 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := raizDeCA(buena); err != nil || string(b) != string(p) {
		t.Fatalf("la buena: %v", err)
	}

	enlace := filepath.Join(dir, "enlace.crt")
	_ = os.Symlink(buena, enlace)
	if _, err := raizDeCA(enlace); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("un enlace no se sigue: %v", err)
	}

	fifo := filepath.Join(dir, "fifo.crt")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	hecho := make(chan error, 1)
	go func() { _, err := raizDeCA(fifo); hecho <- err }()
	select {
	case err := <-hecho:
		if err == nil {
			t.Fatal("un FIFO no es la raíz")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("un FIFO deja raizDeCA colgada")
	}

	grande := filepath.Join(dir, "grande.crt")
	_ = os.WriteFile(grande, append(p, make([]byte, 64<<10)...), 0o644)
	if _, err := raizDeCA(grande); err == nil {
		t.Fatal("más de 64 KiB no se lee")
	}
	if _, err := raizDeCA(dir); err == nil {
		t.Fatal("un directorio no es la raíz")
	}
}
