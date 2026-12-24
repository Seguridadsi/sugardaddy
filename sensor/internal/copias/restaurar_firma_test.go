// SPDX-License-Identifier: AGPL-3.0-only

package copias

// copia.sh y restaurar.sh de verdad, con la firma de las copias (auditoría
// 2026-11-27, V32). Un docker falso hace de la imagen del actualizador: «/app
// firma-copias …» es este mismo binario de pruebas (TestMain) y «age» un age de
// mentira que solo pone y quita la cabecera; lo de compose se apunta y ya.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("SD_PRUEBA_AUXILIAR") == "firma" {
		os.Exit(AuxiliarFirma(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// dockerFalso: el docker de las pruebas. Las rutas de -v se traducen a las de verdad.
const dockerFalso = `#!/usr/bin/env bash
echo "docker $*" >> "$SD_REGISTRO"
case "$*" in
*"exec -T postgres pg_dump"*) printf 'PGDMP volcado de prueba'; exit 0 ;;
*"exec -T postgres pg_restore"*) cat > /dev/null; exit 0 ;;
*"exec -T postgres psql"*) cat > /dev/null; exit 0 ;;
esac
[[ "$1" == run ]] || exit 0
shift
origenes=() destinos=() entrada="" imagen=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	-v)
		o="${2%%:*}" r="${2#*:}"
		r="${r%%:*}"
		# Con el nombre de dentro, como lo vería el programa en el contenedor.
		if [[ "$(basename "$o")" != "$(basename "$r")" ]]; then
			e="$(mktemp -d)"
			ln -s "$o" "$e/$(basename "$r")"
			o="$e/$(basename "$r")"
		fi
		origenes+=("$o") destinos+=("$r")
		shift 2 ;;
	--entrypoint) entrada="$2"; shift 2 ;;
	--user | --network | --cap-drop | --security-opt) shift 2 ;;
	-*) shift ;;
	*) imagen="$1"; shift; break ;;
	esac
done
args=()
for a in "$@"; do
	for i in "${!destinos[@]}"; do
		[[ "$a" == "${destinos[$i]}" ]] && a="${origenes[$i]}"
	done
	args+=("$a")
done
case "$entrada" in
/app) exec env SD_PRUEBA_AUXILIAR=firma "$SD_BINARIO" "${args[@]}" ;;
age)
	if [[ " ${args[*]} " == *" -d "* ]]; then
		IFS= read -r cabecera
		[[ "$cabecera" == "age-encryption.org/v1" ]] || exit 1
		exec cat
	fi
	printf 'age-encryption.org/v1\n'
	exec cat ;;
esac
echo "falso: no sé hacer $entrada" >&2
exit 1
`

type nodoDePrueba struct {
	dir, bin, registro string
	env                []string
}

func nuevoNodoDePrueba(t *testing.T, conImagen bool) *nodoDePrueba {
	t.Helper()
	for _, h := range []string{"bash", "tar"} {
		if _, err := exec.LookPath(h); err != nil {
			t.Skip(h + " no está en esta máquina")
		}
	}
	base := t.TempDir()
	n := &nodoDePrueba{dir: filepath.Join(base, "nodo"), bin: filepath.Join(base, "bin"), registro: filepath.Join(base, "docker.log")}
	for _, d := range []string{n.dir, n.bin, filepath.Join(base, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"copia.sh", "restaurar.sh"} {
		b, err := os.ReadFile("../../../despliegue/nodo/" + s)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(n.dir, s), b, 0o755)
	}
	os.WriteFile(filepath.Join(n.dir, ".env"), []byte("POSTGRES_PASSWORD=x\nNODO_ID=nodo-prueba\n"), 0o600)
	if conImagen {
		os.WriteFile(filepath.Join(n.dir, "versiones.env"), []byte("ACTUALIZADOR_IMAGEN=falsa\nSUGARDADDY_VERSION=0.34.0\n"), 0o644)
	}
	os.WriteFile(filepath.Join(n.bin, "docker"), []byte(dockerFalso), 0o755)
	ejecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	n.env = append(os.Environ(), "TMPDIR="+filepath.Join(base, "tmp"), "PATH="+n.bin+":"+os.Getenv("PATH"),
		"SD_REGISTRO="+n.registro, "SD_BINARIO="+ejecutable)
	return n
}

func (n *nodoDePrueba) correr(t *testing.T, entrada string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", args...)
	cmd.Dir = n.dir
	cmd.Env = n.env
	cmd.Stdin = strings.NewReader(entrada)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (n *nodoDePrueba) docker(t *testing.T) string {
	b, _ := os.ReadFile(n.registro)
	os.Remove(n.registro)
	return string(b)
}

// Una copia «fabricada»: lo que puede hacer quien solo tiene la pública de age y
// escribe en el almacén (con el age falso, la cabecera y el tar).
func fabricar(t *testing.T, ruta string) {
	t.Helper()
	dir := t.TempDir()
	for f, v := range map[string]string{"consola.dump": "PGDMP del atacante", ".env": "PUBLICACION_CLAVES=del-atacante\n", "versiones.env": "ACTUALIZADOR_IMAGEN=del-atacante\n"} {
		os.WriteFile(filepath.Join(dir, f), []byte(v), 0o600)
	}
	tarf, err := exec.Command("tar", "-C", dir, "-cf", "-", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ruta, append([]byte("age-encryption.org/v1\n"), tarf...), 0o600)
}

func TestCopiaFirmadaYRestaurada(t *testing.T) {
	n := nuevoNodoDePrueba(t, true)
	pub, _ := os.ReadFile("testdata/clave-prueba.pub")
	os.WriteFile(filepath.Join(n.dir, "clave-copias.pub"), pub, 0o644)
	// La privada de age se quedó en el nodo (no la dio el cliente al instalar).
	os.WriteFile(filepath.Join(n.dir, "clave-copias.age"), []byte("# created: …\nAGE-SECRET-KEY-1PRUEBA\n"), 0o600)

	// Un nodo de antes, sin clave de firma: la primera copia la crea (la migración).
	out, err := n.correr(t, "", "copia.sh")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "Backup signing key created") {
		t.Fatalf("no dijo que creó la clave:\n%s", out)
	}
	fi, err := os.Stat(filepath.Join(n.dir, ClaveFirma))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("clave-firma-copias: %v %v", fi, err)
	}
	pubFirma, _ := os.ReadFile(filepath.Join(n.dir, ClaveFirmaPub))
	if _, err := LeerPublica(string(pubFirma)); err != nil {
		t.Fatalf("clave-firma-copias.pub: %v %q", err, pubFirma)
	}
	kit, _ := os.ReadFile(filepath.Join(n.dir, "clave-copias.age"))
	if PublicaDeTexto(string(kit)) != strings.Join(strings.Fields(string(pubFirma))[:2], " ") || !strings.Contains(string(kit), "AGE-SECRET-KEY-1PRUEBA") {
		t.Fatalf("clave-copias.age no lleva la pública de firma:\n%s", kit)
	}
	copiasHechas, _ := filepath.Glob(filepath.Join(n.dir, "copias", "sugardaddy-*.tar.age"))
	if len(copiasHechas) != 1 {
		t.Fatalf("copias: %v", copiasHechas)
	}
	copia := copiasHechas[0]
	firma, err := os.ReadFile(copia + SufijoFirma)
	if err != nil {
		t.Fatal(err)
	}
	d, err := ComprobarFirma(firma, copia, []string{string(pubFirma)})
	if err != nil || d.Nodo != "nodo-prueba" || d.Version != "0.34.0" || d.Fichero != filepath.Base(copia) {
		t.Fatalf("la firma: %+v %v", d, err)
	}
	// La clave de firma va dentro de la copia (cifrada): una máquina restaurada sigue con ella.
	b, _ := os.ReadFile(copia)
	cmd := exec.Command("tar", "-tf", "-")
	cmd.Stdin = bytes.NewReader(b[len("age-encryption.org/v1\n"):])
	lista, err := cmd.Output()
	if err != nil || !strings.Contains(string(lista), "./"+ClaveFirma+"\n") {
		t.Fatalf("la copia no lleva la clave de firma: %v\n%s", err, lista)
	}
	// Una segunda copia no crea otra clave.
	time.Sleep(1100 * time.Millisecond)
	if out, err := n.correr(t, "", "copia.sh"); err != nil || strings.Contains(out, "created") {
		t.Fatalf("%v\n%s", err, out)
	}
	if otra, _ := os.ReadFile(filepath.Join(n.dir, ClaveFirmaPub)); !bytes.Equal(otra, pubFirma) {
		t.Fatal("cambió la clave de firma")
	}
	n.docker(t)

	// El kit fuera del nodo (lo que guarda el cliente) y sin la pública en la carpeta.
	kitFuera := filepath.Join(t.TempDir(), "clave-copias.age")
	os.WriteFile(kitFuera, kit, 0o600)
	os.Rename(filepath.Join(n.dir, ClaveFirmaPub), filepath.Join(n.dir, ClaveFirmaPub+".aparte"))
	rel, _ := filepath.Rel(n.dir, copia)

	t.Run("buena: se comprueba y se restaura", func(t *testing.T) {
		out, err := n.correr(t, "", "restaurar.sh", "--comprobar", "-i", kitFuera, rel)
		if err != nil || !strings.Contains(out, "Signature verified with the key from "+kitFuera) || !strings.Contains(out, "node nodo-prueba") || !strings.Contains(out, "Backup authenticated") {
			t.Fatalf("%v\n%s", err, out)
		}
		out, err = n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, rel)
		if err != nil || !strings.Contains(out, "Restored.") || !strings.Contains(out, "Backup authenticated") {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(n.docker(t), "pg_restore") {
			t.Fatal("no restauró la base")
		}
	})

	nada := func(t *testing.T, out string, err error, motivo string) {
		t.Helper()
		if err == nil || !strings.Contains(out, "REJECTED") || !strings.Contains(out, motivo) || strings.Contains(out, "Backup authenticated") {
			t.Fatalf("tenía que rechazarla (%q): %v\n%s", motivo, err, out)
		}
		if log := n.docker(t); strings.Contains(log, "--entrypoint age") || strings.Contains(log, "pg_restore") {
			t.Fatalf("descifró o tocó algo antes de comprobar la firma:\n%s", log)
		}
	}
	falsa := filepath.Join(n.dir, "copias", "sugardaddy-20991231-235959.tar.age")

	t.Run("fabricada sin firma: se rechaza", func(t *testing.T) {
		fabricar(t, falsa)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, "copias/"+filepath.Base(falsa))
		nada(t, out, err, "it has no signature")
	})

	t.Run("fabricada y firmada con otra clave: se rechaza", func(t *testing.T) {
		fabricar(t, falsa)
		priv, _, _ := GenerarClaveFirma("atacante")
		f, _ := FirmarCopia(priv, falsa, "nodo-prueba", "0.34.0", time.Now())
		os.WriteFile(falsa+SufijoFirma, f, 0o644)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, "copias/"+filepath.Base(falsa))
		nada(t, out, err, "signed by another key")
	})

	t.Run("fabricada con la firma de otra copia buena: se rechaza", func(t *testing.T) {
		fabricar(t, falsa)
		os.WriteFile(falsa+SufijoFirma, firma, 0o644)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, "copias/"+filepath.Base(falsa))
		nada(t, out, err, "not the one that was signed")
	})

	t.Run("firmada y luego cambiada: se rechaza", func(t *testing.T) {
		b, _ := os.ReadFile(copia)
		os.WriteFile(copia, append(b, 'x'), 0o600)
		defer os.WriteFile(copia, b, 0o600)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, rel)
		nada(t, out, err, "not the one that was signed")
	})

	t.Run("firma cambiada: se rechaza", func(t *testing.T) {
		os.WriteFile(copia+SufijoFirma, bytes.Replace(firma, []byte("node nodo-prueba"), []byte("node otro-nodo1"), 1), 0o644)
		defer os.WriteFile(copia+SufijoFirma, firma, 0o644)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", kitFuera, rel)
		nada(t, out, err, "does not match")
	})

	t.Run("sin la pública en ningún sitio: se rechaza", func(t *testing.T) {
		sinLinea := filepath.Join(t.TempDir(), "clave-copias.age")
		os.WriteFile(sinLinea, []byte("AGE-SECRET-KEY-1PRUEBA\n"), 0o600)
		out, err := n.correr(t, "y\n", "restaurar.sh", "-i", sinLinea, rel)
		nada(t, out, err, "no public signing key")
		// Un kit con -k que no la lleva: ni se mira la copia.
		out, err = n.correr(t, "y\n", "restaurar.sh", "-k", sinLinea, "-i", sinLinea, rel)
		if err == nil || !strings.Contains(out, "has no signing key") {
			t.Fatalf("%v\n%s", err, out)
		}
		n.docker(t)
	})

	t.Run("sin firma con --unsigned: restaura tras confirmarlo por escrito", func(t *testing.T) {
		fabricar(t, falsa)
		os.Remove(falsa + SufijoFirma)
		out, err := n.correr(t, "yes\ny\n", "restaurar.sh", "--unsigned", "-i", kitFuera, "copias/"+filepath.Base(falsa))
		if err == nil || !strings.Contains(out, "NOT authenticated") || !strings.Contains(out, "Cancelled") {
			t.Fatalf("sin escribir RESTORE UNSIGNED tenía que cancelarse: %v\n%s", err, out)
		}
		if log := n.docker(t); strings.Contains(log, "--entrypoint age") {
			t.Fatalf("descifró antes de confirmar:\n%s", log)
		}
		out, err = n.correr(t, "RESTORE UNSIGNED\ny\n", "restaurar.sh", "--unsigned", "-i", kitFuera, "copias/"+filepath.Base(falsa))
		if err != nil || !strings.Contains(out, "NOT authenticated") || !strings.Contains(out, "Restored.") || strings.Contains(out, "Backup authenticated") {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(n.docker(t), "pg_restore") {
			t.Fatal("no restauró")
		}
	})
}

// En una máquina sin la imagen del actualizador (sin versiones.env) la firma se
// comprueba con ssh-keygen -Y verify. La copia es del formato de antes (openssl),
// que se abre sin age, con una firma como la de copia.sh.
func TestRestaurarFirmaConSSHKeygen(t *testing.T) {
	for _, h := range []string{"ssh-keygen", "openssl"} {
		if _, err := exec.LookPath(h); err != nil {
			t.Skip(h + " no está en esta máquina")
		}
	}
	n := nuevoNodoDePrueba(t, false)
	os.WriteFile(filepath.Join(n.dir, "clave-copias"), []byte("clave-de-prueba"), 0o600)
	contenido := t.TempDir()
	for f, v := range map[string]string{"consola.dump": "volcado", ".env": "POSTGRES_PASSWORD=x\n", "versiones.env": "X=1\n"} {
		os.WriteFile(filepath.Join(contenido, f), []byte(v), 0o600)
	}
	tarf := filepath.Join(t.TempDir(), "copia.tar")
	if out, err := exec.Command("tar", "-C", contenido, "-cf", tarf, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	os.MkdirAll(filepath.Join(n.dir, "copias"), 0o700)
	copia := filepath.Join(n.dir, "copias", "sugardaddy-20261130-031500.tar.age")
	if out, err := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt",
		"-pass", "file:"+filepath.Join(n.dir, "clave-copias"), "-in", tarf, "-out", copia).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	priv, pub, _ := GenerarClaveFirma("sugardaddy-backups nodo-prueba")
	f, err := FirmarCopia(priv, copia, "nodo-prueba", "0.34.0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(copia+SufijoFirma, f, 0o644)
	kit := filepath.Join(t.TempDir(), "kit-recuperacion.txt")
	os.WriteFile(kit, []byte("# Sugardaddy recovery kit\n"+MarcaKit+pub+"\n"), 0o600)
	rel := "copias/" + filepath.Base(copia)

	out, err := n.correr(t, "y\n", "restaurar.sh", "-k", kit, rel)
	if err != nil || !strings.Contains(out, "Signature verified with the key from "+kit) || !strings.Contains(out, "Restored.") {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(n.docker(t), "--entrypoint") {
		t.Fatal("sin versiones.env no hay imagen que usar")
	}
	_, otra, _ := GenerarClaveFirma("otra")
	os.WriteFile(kit, []byte(MarcaKit+otra+"\n"), 0o600)
	out, err = n.correr(t, "y\n", "restaurar.sh", "-k", kit, rel)
	if err == nil || !strings.Contains(out, "REJECTED") || !strings.Contains(out, "does not match") {
		t.Fatalf("con otra clave tenía que rechazarla: %v\n%s", err, out)
	}
	if strings.Contains(n.docker(t), "pg_restore") {
		t.Fatal("restauró una copia con la firma mala")
	}
}
