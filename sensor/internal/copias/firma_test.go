// SPDX-License-Identifier: AGPL-3.0-only

package copias

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func copiaFalsa(t *testing.T, dir string) string {
	t.Helper()
	ruta := filepath.Join(dir, "sugardaddy-20261130-031500.tar.age")
	if err := os.WriteFile(ruta, []byte("age-encryption.org/v1\n…lo que sea…"), 0o600); err != nil {
		t.Fatal(err)
	}
	return ruta
}

func TestFirmaDeCopia(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := GenerarClaveFirma("sugardaddy-backups nodo-prueba")
	if err != nil {
		t.Fatal(err)
	}
	ruta := copiaFalsa(t, dir)
	firma, err := FirmarCopia(priv, ruta, "nodo-prueba", "0.34.0", time.Date(2026, 11, 30, 3, 15, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	d, err := ComprobarFirma(firma, ruta, []string{pub})
	if err != nil {
		t.Fatal(err)
	}
	if d.Nodo != "nodo-prueba" || d.Version != "0.34.0" || d.Fecha != "2026-11-30T03:15:00Z" || d.Fichero != filepath.Base(ruta) {
		t.Fatalf("lo firmado: %+v", d)
	}
	if PublicaDeTexto("AGE-SECRET-KEY-1XYZ\n"+MarcaKit+pub+"\n") != strings.Join(strings.Fields(pub)[:2], " ") {
		t.Fatal("la pública del kit no se lee")
	}
	if PublicaDeTexto("# public key: age1…\nAGE-SECRET-KEY-1XYZ\n") != "" {
		t.Fatal("sin la línea no hay pública")
	}

	t.Run("otra clave", func(t *testing.T) {
		_, otra, _ := GenerarClaveFirma("otra")
		if _, err := ComprobarFirma(firma, ruta, []string{otra}); err == nil || !strings.Contains(err.Error(), "another key") {
			t.Fatalf("tenía que fallar: %v", err)
		}
	})
	t.Run("copia cambiada", func(t *testing.T) {
		g := filepath.Join(dir, "g.tar.age")
		os.WriteFile(g, []byte("age-encryption.org/v1\n…otra cosa…"), 0o600)
		if _, err := ComprobarFirma(firma, g, []string{pub}); err == nil || !strings.Contains(err.Error(), "changed") {
			t.Fatalf("tenía que fallar: %v", err)
		}
	})
	t.Run("manifiesto cambiado", func(t *testing.T) {
		f := bytes.Replace(firma, []byte("date 2026-11-30"), []byte("date 2027-11-30"), 1)
		if _, err := ComprobarFirma(f, ruta, []string{pub}); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("tenía que fallar: %v", err)
		}
	})
	t.Run("firma de otro espacio", func(t *testing.T) {
		if err := ComprobarManifiesto([]byte("lo que sea"), pub); err == nil {
			t.Fatal("tenía que fallar")
		}
	})
	t.Run("sin públicas", func(t *testing.T) {
		if _, err := ComprobarFirma(firma, ruta, nil); err == nil {
			t.Fatal("tenía que fallar")
		}
	})
}

// Lo que hace el nodo lo entiende ssh-keygen (restaurar.sh en una máquina sin la
// imagen del actualizador) y al revés.
func TestFirmaConSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen no está en esta máquina")
	}
	dir := t.TempDir()
	priv, pub, err := GenerarClaveFirma("sugardaddy-backups")
	if err != nil {
		t.Fatal(err)
	}
	clave := filepath.Join(dir, "clave")
	os.WriteFile(clave, priv, 0o600)
	out, err := exec.Command("ssh-keygen", "-y", "-f", clave).CombinedOutput()
	if err != nil || strings.Fields(string(out))[1] != strings.Fields(pub)[1] {
		t.Fatalf("ssh-keygen no lee la privada: %v %s", err, out)
	}
	ruta := copiaFalsa(t, dir)
	firma, err := FirmarCopia(priv, ruta, "n", "v", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m, armada, err := separarFirma(firma)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "sig"), armada, 0o600)
	os.WriteFile(filepath.Join(dir, "firmantes"), []byte("sugardaddy "+pub+"\n"), 0o600)
	verificar := func(mensaje []byte) error {
		cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", filepath.Join(dir, "firmantes"), "-I", "sugardaddy", "-n", EspacioFirma, "-s", filepath.Join(dir, "sig"))
		cmd.Stdin = bytes.NewReader(mensaje)
		o, err := cmd.CombinedOutput()
		if err != nil {
			return &exec.ExitError{Stderr: o}
		}
		return nil
	}
	if err := verificar(m); err != nil {
		t.Fatalf("ssh-keygen no da por buena la firma: %v", err)
	}
	if verificar(append(m, 'x')) == nil {
		t.Fatal("ssh-keygen da por buena una firma de otro texto")
	}

	// Al revés: una clave y una firma de ssh-keygen.
	exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "de-ssh", "-f", filepath.Join(dir, "k2")).Run()
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-q", "-f", filepath.Join(dir, "k2"), "-n", EspacioFirma)
	cmd.Stdin = bytes.NewReader(m)
	sig2, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	pub2, _ := os.ReadFile(filepath.Join(dir, "k2.pub"))
	if err := ComprobarManifiesto(append(append([]byte{}, m...), sig2...), string(pub2)); err != nil {
		t.Fatalf("la firma de ssh-keygen no se da por buena: %v", err)
	}
	priv2, _ := os.ReadFile(filepath.Join(dir, "k2"))
	if _, p, err := LeerClaveFirma(priv2); err != nil || strings.Fields(p)[1] != strings.Fields(string(pub2))[1] {
		t.Fatalf("la privada de ssh-keygen no se lee: %v", err)
	}
}

func TestAuxiliarFirma(t *testing.T) {
	dir := t.TempDir()
	var priv, pub, e bytes.Buffer
	if AuxiliarFirma([]string{"clave", "c"}, nil, &priv, &e) != 0 {
		t.Fatal(e.String())
	}
	if AuxiliarFirma([]string{"publica"}, bytes.NewReader(priv.Bytes()), &pub, &e) != 0 || !strings.HasPrefix(pub.String(), "ssh-ed25519 ") {
		t.Fatal(e.String())
	}
	clave := filepath.Join(dir, "clave")
	os.WriteFile(clave, priv.Bytes(), 0o600)
	ruta := copiaFalsa(t, dir)
	var firma bytes.Buffer
	if AuxiliarFirma([]string{"firmar", clave, ruta, "n", "v"}, nil, &firma, &e) != 0 {
		t.Fatal(e.String())
	}
	os.WriteFile(ruta+SufijoFirma, firma.Bytes(), 0o600)
	var ok bytes.Buffer
	if AuxiliarFirma([]string{"comprobar", strings.TrimSpace(pub.String()), ruta + SufijoFirma}, nil, &ok, &e) != 0 || ok.String() != "ok\n" {
		t.Fatal(e.String())
	}
	_, otra, _ := GenerarClaveFirma("x")
	if AuxiliarFirma([]string{"comprobar", otra, ruta + SufijoFirma}, nil, &ok, &e) == 0 {
		t.Fatal("con otra pública tenía que fallar")
	}
}

// La prueba mensual mira la firma como restaurar.sh: una mala la hace fallar; sin
// firma (copias de antes) pasa, pero lo dice.
func TestComprobarConFirma(t *testing.T) {
	dir := t.TempDir()
	b, _ := os.ReadFile("testdata/sugardaddy-20261101-031500.tar.age")
	f := filepath.Join(dir, "sugardaddy-20261101-031500.tar.age")
	os.WriteFile(f, b, 0o600)
	suma, _, _ := HuellaFichero(f)
	priv, pub, _ := GenerarClaveFirma("nodo")
	firma, _ := FirmarCopia(priv, f, "nodo", "0.34.0", time.Date(2026, 11, 1, 3, 15, 0, 0, time.UTC))
	ctx := t.Context()
	if c := Comprobar(ctx, f, "x", suma, firma, pub, "", ""); c.Resultado != PruebaSinClave || c.Firma != "buena" || c.FirmadaElDia != "2026-11-01T03:15:00Z" || !strings.Contains(c.Detalle, "Signed by this node") {
		t.Fatalf("%+v", c)
	}
	if c := Comprobar(ctx, f, "x", suma, nil, pub, "", ""); c.Resultado != PruebaSinClave || c.Firma != "falta" || !strings.Contains(c.Detalle, "--unsigned") {
		t.Fatalf("%+v", c)
	}
	_, otra, _ := GenerarClaveFirma("otra")
	if c := Comprobar(ctx, f, "x", suma, firma, otra, "", ""); c.Resultado != PruebaFallo || c.Firma != "mala" {
		t.Fatalf("%+v", c)
	}
	if c := Comprobar(ctx, f, "x", suma, firma, "", "", ""); c.Resultado != PruebaSinClave || c.Firma != "sin-publica" {
		t.Fatalf("%+v", c)
	}
}
