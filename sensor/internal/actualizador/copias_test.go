// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/canodo"
	"github.com/kinomakino/sugardaddy/sensor/internal/copias"
)

// tarDeCopia arma una copia como la de copia.sh: el volcado, .env y la carpeta
// /data de Caddy bajo caddy/, con la CA de antes y la propia.
func tarDeCopia(t *testing.T, grande int) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	volcado := make([]byte, grande)
	_, _ = rand.Read(volcado)
	ficheros := []struct {
		nombre string
		datos  []byte
	}{
		{"./consola.dump", volcado},
		{"./.env", []byte("POSTGRES_PASSWORD=x\n")},
		{"./caddy/caddy/pki/authorities/local/root.crt", []byte("raiz vieja")},
		{"./caddy/caddy/pki/authorities/local/root.key", []byte("CLAVE VIEJA")},
		{"./caddy/caddy/pki/authorities/local/intermediate.key", []byte("CLAVE VIEJA 2")},
		{"./caddy/caddy/certificates/local/consola.local/consola.local.key", []byte("hoja vieja")},
		{"./caddy/caddy/certificates/nodo/consola.local/consola.local.crt", []byte("hoja nueva")},
		{"./ca-nodo/raiz.crt", []byte("raiz nueva")},
	}
	for _, d := range []string{"./", "./caddy/", "./caddy/caddy/", "./caddy/caddy/pki/", "./caddy/caddy/pki/authorities/", "./caddy/caddy/pki/authorities/local/"} {
		_ = tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o700})
	}
	for _, f := range ficheros {
		_ = tw.WriteHeader(&tar.Header{Name: f.nombre, Mode: 0o600, Size: int64(len(f.datos))})
		_, _ = tw.Write(f.datos)
	}
	_ = tw.Close()
	return b.Bytes()
}

func nombresDelTar(t *testing.T, b []byte) []string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(b))
	var n []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n = append(n, h.Name)
	}
	sort.Strings(n)
	return n
}

func cifrarGo(t *testing.T, claro []byte, clave string) []byte {
	t.Helper()
	var b bytes.Buffer
	c, err := nuevoCifrador(&b, clave)
	if err != nil {
		t.Fatal(err)
	}
	// En trozos raros, para probar el búfer.
	for i := 0; i < len(claro); i += 7777 {
		_, _ = c.Write(claro[i:min(i+7777, len(claro))])
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func descifrarGo(t *testing.T, cifrado []byte, clave string) ([]byte, error) {
	t.Helper()
	d, err := nuevoDescifrador(bytes.NewReader(cifrado), clave)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(d)
}

func TestCifradoIdaYVuelta(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 64*1024 - 1, 64 * 1024, 200001} {
		claro := make([]byte, n)
		_, _ = rand.Read(claro)
		got, err := descifrarGo(t, cifrarGo(t, claro, "clave"), "clave")
		if err != nil || !bytes.Equal(got, claro) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
	// Con otra clave el relleno sale mal casi siempre, no siempre: el formato de openssl enc
	// no lleva comprobación propia, y una de cada 256 veces el último byte parece un relleno
	// válido. Lo que no puede pasar nunca es que devuelva el contenido; y con varias claves
	// malas, alguna tiene que dar error.
	cifrado := cifrarGo(t, []byte("hola"), "buena")
	errores := 0
	for _, mala := range []string{"mala", "otra", "buena ", "Buena"} {
		got, err := descifrarGo(t, cifrado, mala)
		if err != nil {
			errores++
		} else if bytes.Equal(got, []byte("hola")) {
			t.Fatalf("the key %q must not open the backup", mala)
		}
	}
	if errores == 0 {
		t.Fatal("a wrong key must be an error")
	}
	c := cifrarGo(t, make([]byte, 100), "k")
	if _, err := descifrarGo(t, c[:len(c)-5], "k"); err == nil {
		t.Fatal("a truncated backup must be an error")
	}
}

// Con el openssl de verdad, en los dos sentidos: lo que cifra copia.sh lo lee
// esto, y lo que escribe esto lo lee restaurar.sh.
func TestCompatibleConOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	claveF := filepath.Join(dir, "clave-copias")
	_ = os.WriteFile(claveF, []byte("Zm9vYmFyYmF6cXV4cXV1eA9xvJ2s4Y1PuK3KfQ1Lr6V0d3Bk4m6m7m8n9o0p1q2r3s4\n"), 0o600)
	claro := tarDeCopia(t, 300000)
	en := filepath.Join(dir, "claro")
	_ = os.WriteFile(en, claro, 0o600)
	cif := filepath.Join(dir, "c.enc")
	if out, err := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt", "-pass", "file:"+claveF, "-in", en, "-out", cif).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b, _ := os.ReadFile(cif)
	clave, err := claveDeCopias(claveF)
	if err != nil {
		t.Fatal(err)
	}
	got, err := descifrarGo(t, b, clave)
	if err != nil || !bytes.Equal(got, claro) {
		t.Fatalf("Go cannot read what openssl wrote: %v", err)
	}
	// Lo que escribe Go lleva la marca y la etiqueta: sin ellas es lo que lee openssl enc.
	nuevo := cifrarGo(t, claro, clave)
	_ = os.WriteFile(cif, nuevo[len(marcaHMAC):len(nuevo)-tamEtiqueta], 0o600)
	out, err := exec.Command("openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-pass", "file:"+claveF, "-in", cif).Output()
	if err != nil || !bytes.Equal(out, claro) {
		t.Fatalf("openssl cannot read what Go wrote: %v", err)
	}
}

// Un byte cambiado, en la marca, la sal, el cuerpo o la etiqueta, se rechaza al abrir,
// antes de descifrar (siempre, no «casi siempre» como el relleno); y una copia cortada.
func TestCopiaConHMACRechazaManipulacion(t *testing.T) {
	claro := tarDeCopia(t, 5000)
	cif := cifrarGo(t, claro, "clave")
	if !bytes.HasPrefix(cif, []byte(marcaHMAC)) {
		t.Fatal("a new backup carries the HMAC mark")
	}
	d, err := nuevoDescifrador(bytes.NewReader(cif), "clave")
	if err != nil || d.Legado {
		t.Fatalf("a good backup must open as authenticated: %v", err)
	}
	for _, pos := range []int{0, 9, 20, len(cif) / 2, len(cif) - 40, len(cif) - 1} {
		malo := slices.Clone(cif)
		malo[pos] ^= 1
		if _, err := nuevoDescifrador(bytes.NewReader(malo), "clave"); err == nil {
			t.Fatalf("a changed byte at %d must be rejected", pos)
		}
	}
	if _, err := nuevoDescifrador(bytes.NewReader(cif), "otra"); err == nil {
		t.Fatal("a wrong key must be rejected")
	}
	if _, err := nuevoDescifrador(bytes.NewReader(cif[:len(cif)-1]), "clave"); err == nil {
		t.Fatal("a truncated backup must be rejected")
	}
}

// La de antes (sin marca) se sigue leyendo, y se dice que no está autenticada.
func TestCopiaVieja_SeLeeConAviso(t *testing.T) {
	cif := cifrarGo(t, []byte("hola"), "clave")
	viejo := cif[len(marcaHMAC) : len(cif)-tamEtiqueta]
	d, err := nuevoDescifrador(bytes.NewReader(viejo), "clave")
	if err != nil || !d.Legado {
		t.Fatalf("an old backup must open and be marked as not authenticated: %v", err)
	}
	if got, _ := io.ReadAll(d); string(got) != "hola" {
		t.Fatalf("got %q", got)
	}
}

// restaurar.sh lee lo que escribe Go: comprueba el HMAC antes de descifrar y rechaza un
// byte cambiado sin abrir nada.
func TestRestaurarShLeeCopiaConHMAC(t *testing.T) {
	for _, h := range []string{"openssl", "tar", "bash"} {
		if _, err := exec.LookPath(h); err != nil {
			t.Skip(h + " no está en esta máquina")
		}
	}
	dir := t.TempDir()
	b, err := os.ReadFile("scripts/restaurar.sh")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "restaurar.sh"), b, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "clave-copias"), []byte("Zm9vYmFyYmF6cXV4\n"), 0o600)
	contenido := t.TempDir()
	for f, v := range map[string]string{"consola.dump": "volcado", ".env": "X=1\n", "versiones.env": "X=1\n"} {
		_ = os.WriteFile(filepath.Join(contenido, f), []byte(v), 0o600)
	}
	tarf := filepath.Join(t.TempDir(), "c.tar")
	if out, err := exec.Command("tar", "-C", contenido, "-cf", tarf, "consola.dump", ".env", "versiones.env").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	claro, _ := os.ReadFile(tarf)
	cif := cifrarGo(t, claro, "Zm9vYmFyYmF6cXV4")
	correr := func(datos []byte) (string, error) {
		_ = os.WriteFile(filepath.Join(dir, "sugardaddy-1.tar.enc"), datos, 0o600)
		out, err := exec.Command("bash", filepath.Join(dir, "restaurar.sh"), "--unsigned", "--comprobar", "sugardaddy-1.tar.enc").CombinedOutput()
		return string(out), err
	}
	out, err := correr(cif)
	if err != nil || !strings.Contains(out, "HMAC-SHA256 checked before decrypting") || !strings.Contains(out, "The backup can be restored") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, pos := range []int{3, 12, len(cif) / 2, len(cif) - 5} {
		malo := slices.Clone(cif)
		malo[pos] ^= 1
		out, err := correr(malo)
		if err == nil || strings.Contains(out, "can be restored") || (pos >= len(marcaHMAC) && !strings.Contains(out, "does not authenticate")) {
			t.Fatalf("byte %d changed must be rejected: %v\n%s", pos, err, out)
		}
	}
}

func TestLimpiarCopias(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "copias"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "clave-copias"), []byte("la-clave\n"), 0o600)
	if _, err := canodo.Generar(filepath.Join(dir, DirCA), "consola.local", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	con := tarDeCopia(t, 1000)
	_ = os.WriteFile(filepath.Join(dir, "copias", "sugardaddy-20261101-031500.tar.enc"), cifrarGo(t, con, "la-clave"), 0o600)
	// Una copia ya sin la CA vieja: no se reescribe.
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "./consola.dump", Mode: 0o600, Size: 2})
	_, _ = tw.Write([]byte("ok"))
	_ = tw.Close()
	sinCA := cifrarGo(t, b.Bytes(), "la-clave")
	limpia := filepath.Join(dir, "copias", "sugardaddy-20261102-031500.tar.enc")
	_ = os.WriteFile(limpia, sinCA, 0o600)
	// Una cifrada con otra clave: no se puede leer, no se toca.
	otra := cifrarGo(t, con, "otra")
	ajena := filepath.Join(dir, "copias", "sugardaddy-20261103-031500.tar.enc")
	_ = os.WriteFile(ajena, otra, 0o600)
	// Una de age: va a la clave pública del cliente, el nodo no la abre. Se dice y no se toca.
	deAge := filepath.Join(dir, "copias", "sugardaddy-20261104-031500.tar.age")
	_ = os.WriteFile(deAge, []byte("age-encryption.org/v1\n"), 0o600)

	r, err := LimpiarCopias(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.Limpias != 1 || len(r.Ilegibles) != 2 || !slices.Contains(r.Ilegibles, "sugardaddy-20261103-031500.tar.enc") ||
		!slices.Contains(r.Ilegibles, "sugardaddy-20261104-031500.tar.age") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(deAge); string(b) != "age-encryption.org/v1\n" {
		t.Fatal("an age backup must not be touched")
	}
	nueva, _ := os.ReadFile(filepath.Join(dir, "copias", "sugardaddy-20261101-031500.tar.enc"))
	claro, err := descifrarGo(t, nueva, "la-clave")
	if err != nil {
		t.Fatal(err)
	}
	nombres := strings.Join(nombresDelTar(t, claro), "\n")
	if strings.Contains(nombres, "/local") || bytes.Contains(claro, []byte("CLAVE VIEJA")) || bytes.Contains(claro, []byte("hoja vieja")) {
		t.Fatalf("the old CA is still in the backup:\n%s", nombres)
	}
	for _, queda := range []string{"./consola.dump", "./.env", "./caddy/caddy/certificates/nodo/consola.local/consola.local.crt", "./ca-nodo/raiz.crt", "./caddy/caddy/pki/authorities/"} {
		if !strings.Contains(nombres, queda) {
			t.Fatalf("%s must stay in the backup:\n%s", queda, nombres)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "copias", "sugardaddy-20261101-031500.tar.enc")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(limpia); !bytes.Equal(b, sinCA) {
		t.Fatal("a backup without the old CA must not be rewritten")
	}
	if b, _ := os.ReadFile(ajena); !bytes.Equal(b, otra) {
		t.Fatal("an unreadable backup must not be touched")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "copias", "*.tmp")); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}
	// Otra pasada: ya no hay nada que quitar.
	if r, _ := LimpiarCopias(dir); r.Limpias != 0 {
		t.Fatalf("second pass: %+v", r)
	}
}

func TestDeLaCAVieja(t *testing.T) {
	si := []string{"./caddy/caddy/pki/authorities/local/root.key", "caddy/caddy/pki/authorities/local", "./caddy/caddy/certificates/local/x/x.key", "./caddy/pki/authorities/local/"}
	no := []string{"./caddy/caddy/pki/authorities/nodo/x", "./caddy/caddy/certificates/nodo/x.crt", "./consola.dump", "./otra/pki/authorities/local/root.key", "./caddy/caddy/pki/authorities/localidad/x", "./caddy/caddy/pki/authorities/"}
	for _, n := range si {
		if !deLaCAVieja(n) {
			t.Errorf("%s must be removed", n)
		}
	}
	for _, n := range no {
		if deLaCAVieja(n) {
			t.Errorf("%s must stay", n)
		}
	}
}

// contenidoDelTar devuelve lo que hay en cada entrada (y su modo) de una copia en claro.
func contenidoDelTar(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(b))
	m := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return m
		}
		if err != nil {
			t.Fatal(err)
		}
		datos, _ := io.ReadAll(tr)
		h.PAXRecords = map[string]string{"datos": string(datos)}
		m[h.Name] = h
	}
}

// Una copia de antes del cambio: sin ca-nodo/, con la CA de Caddy y su raíz.
func tarDeAntesDelCambio(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range []struct{ n, d string }{
		{"./consola.dump", "volcado"},
		{"./.env", "POSTGRES_PASSWORD=x\nCA_NODO=\nTLS_MODO=interno"},
		{"./ca-raiz.crt", "raiz vieja"},
		{"./caddy/caddy/pki/authorities/local/root.key", "CLAVE VIEJA"},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: f.n, Mode: 0o600, Size: int64(len(f.d))})
		_, _ = tw.Write([]byte(f.d))
	}
	_ = tw.Close()
	return b.Bytes()
}

// A5: una copia de antes del cambio, ya sin la CA de Caddy, se tiene que poder
// restaurar en otra máquina con la raíz que tienen los equipos.
func TestLimpiarCopiasLesPoneLaCAPropia(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "copias"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "clave-copias"), []byte("k\n"), 0o600)
	ca, err := canodo.Generar(filepath.Join(dir, DirCA), "consola.local", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	copia := filepath.Join(dir, "copias", "sugardaddy-20261101-031500.tar.enc")
	viejo := cifrarGo(t, tarDeAntesDelCambio(t), "k")
	_ = os.WriteFile(copia, viejo, 0o600)
	// Un enlace duro al fichero de antes: lo que ve es lo que queda en disco del viejo.
	enlace := filepath.Join(t.TempDir(), "enlace")
	if err := os.Link(copia, enlace); err != nil {
		t.Fatal(err)
	}
	if r, err := LimpiarCopias(dir); err != nil || r.Limpias != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	b, _ := os.ReadFile(copia)
	claro, err := descifrarGo(t, b, "k")
	if err != nil {
		t.Fatal(err)
	}
	m := contenidoDelTar(t, claro)
	if _, ok := m["./caddy/caddy/pki/authorities/local/root.key"]; ok {
		t.Fatal("the old CA is still there")
	}
	env := m["./.env"].PAXRecords["datos"]
	if env != "POSTGRES_PASSWORD=x\nTLS_MODO=interno\nCA_NODO=nodo\n" {
		t.Fatalf(".env: %q", env)
	}
	if m["./ca-raiz.crt"].PAXRecords["datos"] != string(ca.RaizPEM()) {
		t.Fatal("ca-raiz.crt must be the new root")
	}
	for _, n := range []string{"raiz.crt", "intermedia.crt", "intermedia.key"} {
		h := m["./ca-nodo/"+n]
		propio, _ := os.ReadFile(filepath.Join(dir, DirCA, n))
		if h == nil || h.PAXRecords["datos"] != string(propio) {
			t.Fatalf("ca-nodo/%s must be in the backup", n)
		}
	}
	if m["./ca-nodo/intermedia.key"].Mode != 0o600 || m["./ca-nodo/"].Mode != 0o700 {
		t.Fatal("the key keeps its modes")
	}
	if m["./consola.dump"].PAXRecords["datos"] != "volcado" {
		t.Fatal("the rest stays")
	}
	// Lo que quedó del fichero viejo ya no es la copia cifrada.
	quedo, _ := os.ReadFile(enlace)
	if len(quedo) != len(viejo) || bytes.Equal(quedo, viejo) {
		t.Fatal("the old file must be overwritten before it is replaced")
	}
	if _, err := descifrarGo(t, quedo, "k"); err == nil {
		t.Fatal("what is left of the old file must not decrypt")
	}
	// Y la lee el tar de verdad, como restaurar.sh (sin la marca de 8 bytes ni la etiqueta de 32).
	if _, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command("sh", "-c", "tail -c +9 "+copia+" | head -c $(( $(wc -c < "+copia+") - 40 )) | openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:"+filepath.Join(dir, "clave-copias")+" | tar -tvf -").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "ca-nodo/intermedia.key") {
			t.Fatalf("%v\n%s", err, out)
		}
	}
}

// A11: copia.sh y la limpieza no van a la vez.
func TestCerrojoDeCopias(t *testing.T) {
	dir := t.TempDir()
	soltar, err := cerrojoCopias(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Otro (como copia.sh con flock) no lo coge mientras tanto.
	f, _ := os.OpenFile(filepath.Join(dir, "copias", ".cerrojo"), os.O_RDWR, 0)
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		t.Fatal("the lock must be held")
	}
	soltar()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("released: %v", err)
	}
	if _, err := cerrojoCopias(dir, 1500*time.Millisecond); err == nil || !strings.Contains(err.Error(), "copia.sh") {
		t.Fatalf("while a backup runs it waits and then says so: %v", err)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// Una copia vieja (.tar.enc, AES-CBC sin MAC) que se reescribe queda firmada con
// la clave del nodo: cambiarle un byte después se nota al comprobar la firma. Sin
// clave de firma se reescribe igual, y se dice que quedó sin firmar.
func TestLimpiarCopiasFirmaLaReescrita(t *testing.T) {
	for _, conClave := range []bool{true, false} {
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "copias"), 0o700)
		_ = os.WriteFile(filepath.Join(dir, "clave-copias"), []byte("k\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("NODO_ID=nodo-prueba\n"), 0o600)
		if _, err := canodo.Generar(filepath.Join(dir, DirCA), "consola.local", "", time.Now()); err != nil {
			t.Fatal(err)
		}
		var pub string
		if conClave {
			priv, p, err := copias.GenerarClaveFirma("prueba")
			if err != nil {
				t.Fatal(err)
			}
			pub = p
			_ = os.WriteFile(filepath.Join(dir, copias.ClaveFirma), priv, 0o600)
		}
		copia := filepath.Join(dir, "copias", "sugardaddy-20261101-031500.tar.enc")
		_ = os.WriteFile(copia, cifrarGo(t, tarDeAntesDelCambio(t), "k"), 0o600)
		// Una firma vieja de antes de reescribirla ya no vale: se quita o se sustituye.
		_ = os.WriteFile(copia+".firma", []byte("vieja"), 0o644)
		r, err := LimpiarCopias(dir)
		if err != nil || r.Limpias != 1 {
			t.Fatalf("%+v %v", r, err)
		}
		f, err := os.ReadFile(copia + ".firma")
		if !conClave {
			if err == nil || len(r.SinFirma) != 1 {
				t.Fatalf("without a key: firma=%q %+v", f, r)
			}
			continue
		}
		if err != nil || len(r.SinFirma) != 0 {
			t.Fatalf("%v %+v", err, r)
		}
		d, err := copias.ComprobarFirma(f, copia, []string{pub})
		if err != nil || d.Nodo != "nodo-prueba" || d.Fichero != filepath.Base(copia) {
			t.Fatalf("%+v %v", d, err)
		}
		b, _ := os.ReadFile(copia)
		b[len(b)-20] ^= 1
		_ = os.WriteFile(copia, b, 0o600)
		if _, err := copias.ComprobarFirma(f, copia, []string{pub}); err == nil {
			t.Fatal("a changed backup must not pass the signature")
		}
	}
}
