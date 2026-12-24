// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// La línea base que lleva la imagen del actualizador tiene que ser la de
// despliegue/appliance, letra por letra y con el modo de cada fichero: si cambia algo
// allí, se lanza herramientas/fijar-linea-base.sh (que sube el número).
func TestLineaBaseEsLaDelAppliance(t *testing.T) {
	lb, err := LeerLineaBase()
	if err != nil {
		t.Fatal(err)
	}
	appliance := filepath.Join("..", "..", "..", "despliegue", "appliance")
	// El repositorio público de Community lleva la línea base pero no despliegue/appliance:
	// allí no hay con qué comparar.
	if _, err := os.Stat(appliance); err != nil {
		t.Skip("despliegue/appliance is not in this tree")
	}
	for plataforma, fs := range lb.Ficheros {
		vistas := map[string]bool{}
		for _, f := range fs {
			if vistas[f.Ruta] {
				t.Fatalf("%s: %s twice", plataforma, f.Ruta)
			}
			vistas[f.Ruta] = true
			fuente, err := os.ReadFile(filepath.Join(appliance, f.Capa, f.Ruta))
			if err != nil {
				t.Fatalf("%s: %v", f.Ruta, err)
			}
			copia, err := f.contenido()
			if err != nil || !bytes.Equal(fuente, copia) {
				t.Fatalf("lineabase/ficheros/%s%s is not the same as despliegue/appliance/%s%s: run herramientas/fijar-linea-base.sh", f.Capa, f.Ruta, f.Capa, f.Ruta)
			}
		}
		// Lo que no puede faltar ni sobrar en ninguna plataforma.
		for _, r := range []string{"/etc/sysctl.d/60-sugardaddy-cis.conf", "/etc/ssh/sshd_config.d/05-sugardaddy-cis.conf", "/etc/sudoers.d/60-sugardaddy-cis", "/usr/local/lib/sugardaddy/integridad"} {
			if !vistas[r] {
				t.Fatalf("%s: the baseline does not carry %s", plataforma, r)
			}
		}
		for r := range vistas {
			if strings.HasPrefix(r, "/etc/netplan/") || strings.HasPrefix(r, "/etc/cloud/") || r == "/etc/docker/daemon.json" || strings.HasPrefix(r, "/etc/apt/sources.list.d/") {
				t.Fatalf("%s: the baseline must not carry %s (each machine changes it)", plataforma, r)
			}
		}
	}
	for _, f := range lb.Ficheros["azure"] {
		if strings.HasPrefix(f.Ruta, "/etc/systemd/system/serial-getty@ttyS0.service.d/") {
			t.Fatal("the cloud images do not carry the serial console screen")
		}
		if f.Ruta == "/etc/ssh/sshd_config.d/05-sugardaddy-cis.conf" && f.Capa != "raiz-azure" {
			t.Fatalf("Azure takes its own sshd configuration, not the one of %s", f.Capa)
		}
	}
	// Completa y con el número al día: lo dice la propia herramienta.
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("no sha256sum")
	}
	if out, err := exec.Command("bash", filepath.Join("..", "..", "..", "herramientas", "fijar-linea-base.sh"), "--comprobar").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
}

func TestManifiestoLineaBaseMalFormado(t *testing.T) {
	h := strings.Repeat("a", 64)
	buenas := "linea-base 3 " + h + "\nhipervisor 0644 raiz /etc/issue\n"
	if lb, err := leerManifiestoLineaBase([]byte(buenas)); err != nil || lb.Numero != 3 || lb.Ficheros["hipervisor"][0].Modo != 0o644 {
		t.Fatalf("%+v %v", lb, err)
	}
	for _, malo := range []string{
		"",
		"linea-base 0 " + h + "\nhipervisor 0644 raiz /etc/issue\n",
		"linea-base 3 " + h + "\n",
		"linea-base 3 " + h + "\nhipervisor 4755 raiz /etc/issue\n",
		"linea-base 3 " + h + "\nhipervisor 0666 raiz /etc/issue\n",
		"linea-base 3 " + h + "\nhipervisor 0722 raiz /etc/issue\n",
		"linea-base 3 " + h + "\nhipervisor 0644 raiz /etc/../root/.ssh/authorized_keys\n",
		"linea-base 3 " + h + "\nhipervisor 0644 raiz /root/.bashrc\n",
		"linea-base 3 " + h + "\nhipervisor 0644 otra /etc/issue\n",
		"linea-base 3 " + h + "\nvmware 0644 raiz /etc/issue\n",
		"linea-base 3 " + h + "\nhipervisor 0644 raiz /etc/issue de más\n",
	} {
		if _, err := leerManifiestoLineaBase([]byte(malo)); err == nil {
			t.Fatalf("accepted: %q", malo)
		}
	}
}

func applianceDePrueba(t *testing.T, env string) string {
	r := raizMaquina(t)
	for _, d := range []string{"etc/sugardaddy", "var/lib/sugardaddy", "usr/local/lib/sugardaddy"} {
		if err := os.MkdirAll(filepath.Join(r, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r, rutaApplianceEnv), []byte(env), 0o644); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMaquinaLineaBase(t *testing.T) {
	lb, err := LeerLineaBase()
	if err != nil {
		t.Fatal(err)
	}
	o := &ordenes{
		hay:     map[string]bool{"systemctl": true, "systemd-run": true},
		salidas: map[string]string{"systemctl is-active " + UnidadLineaBase: "inactive\n"},
	}
	lanzadas := func() int {
		n := 0
		for _, l := range o.llamadas {
			if strings.HasPrefix(l, "systemd-run") && strings.Contains(l, UnidadLineaBase) {
				n++
			}
		}
		return n
	}
	// Una máquina del cliente: su sistema es suyo.
	if n, e, _ := o.maquina(raizMaquina(t)).lineaBase(false, lb, nil, false); n != 0 || e != PiezaNoAplica || lanzadas() != 0 {
		t.Fatalf("%d %s", n, e)
	}
	// Un appliance de antes de la 0.4.0: reinstalar, no se toca.
	r := applianceDePrueba(t, "APPLIANCE_VERSION=0.3.0\n")
	if _, e, d := o.maquina(r).lineaBase(true, lb, nil, false); e != PiezaNoAplica || !strings.Contains(d, "reinstall") || lanzadas() != 0 {
		t.Fatalf("%s %s", e, d)
	}
	// La máquina del banco e2e, marcada como appliance sin serlo (herramientas/e2e/motor.sh): tampoco.
	r = applianceDePrueba(t, "APPLIANCE_VERSION=\"banco-e2e\"\n")
	if _, e, _ := o.maquina(r).lineaBase(true, lb, nil, false); e != PiezaNoAplica || lanzadas() != 0 {
		t.Fatal(e)
	}
	// Uno de la 0.4.0 (sin número: 0) en Azure: se lanza, con los ficheros de Azure.
	r = applianceDePrueba(t, "APPLIANCE_VERSION=0.4.0\nPLATAFORMA=azure\n")
	m := o.maquina(r)
	// Mientras Docker o gVisor se actualizan, espera.
	if _, e, _ := m.lineaBase(true, lb, nil, true); e != "espera" || lanzadas() != 0 {
		t.Fatal(e)
	}
	n, e, d := m.lineaBase(true, lb, nil, false)
	if n != 0 || e != "lanzada" || lanzadas() != 1 {
		t.Fatalf("%d %s %s", n, e, d)
	}
	ultima := o.llamadas[len(o.llamadas)-1]
	if !strings.HasSuffix(ultima, rutaGuionLineaBase+" "+itoa(lb.Numero)) || !strings.Contains(ultima, "--property=Type=oneshot") {
		t.Fatal(ultima)
	}
	if b, _ := os.ReadFile(filepath.Join(r, rutaGuionLineaBase)); !bytes.Equal(b, GuionLineaBase) {
		t.Fatal("the script on the machine is not the one of this version")
	}
	lista, err := os.ReadFile(filepath.Join(r, rutaOrigenLineaBase, "lista"))
	if err != nil || !strings.Contains(string(lista), "0600 /etc/ssh/sshd_config.d/05-sugardaddy-cis.conf\n") || !strings.Contains(string(lista), "0440 /etc/sudoers.d/60-sugardaddy-cis\n") {
		t.Fatalf("%s %v", lista, err)
	}
	if len(strings.Split(strings.TrimSpace(string(lista)), "\n")) != len(lb.Ficheros["azure"]) {
		t.Fatal("the list does not carry every file of the platform")
	}
	sshd, _ := os.ReadFile(filepath.Join(r, rutaOrigenLineaBase, "ficheros/etc/ssh/sshd_config.d/05-sugardaddy-cis.conf"))
	deAzure, _ := os.ReadFile(filepath.Join("lineabase", "ficheros", "raiz-azure", "etc/ssh/sshd_config.d/05-sugardaddy-cis.conf"))
	if len(sshd) == 0 || !bytes.Equal(sshd, deAzure) {
		t.Fatal("Azure must get its own sshd configuration")
	}
	if fi, err := os.Stat(filepath.Join(r, rutaOrigenLineaBase)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the staging folder must be for root only: %v", fi)
	}
	// En marcha: no se lanza otra.
	o.salidas["systemctl is-active "+UnidadLineaBase] = "activating\n"
	if _, e, _ := m.lineaBase(true, lb, nil, false); e != "en-marcha" || lanzadas() != 1 {
		t.Fatal(e)
	}
	o.salidas["systemctl is-active "+UnidadLineaBase] = "inactive\n"
	// Falló hace poco: espera seis horas; después, otra vez.
	ahora := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	m.Ahora = func() time.Time { return ahora }
	estado := `{"estado":"fallo","numero":` + itoa(lb.Numero) + `,"detalle":"sshd rejects it","cuando":"2026-12-02T11:00:00Z"}`
	if err := os.WriteFile(filepath.Join(r, rutaEstadoLineaBase), []byte(estado), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, e, d := m.lineaBase(true, lb, nil, false); n != 0 || e != "espera" || !strings.Contains(d, "sshd rejects it") || lanzadas() != 1 {
		t.Fatalf("%d %s %s", n, e, d)
	}
	ahora = ahora.Add(7 * time.Hour)
	if _, e, _ := m.lineaBase(true, lb, nil, false); e != "lanzada" || lanzadas() != 2 {
		t.Fatal(e)
	}
	// Aplicada: al día, y no se vuelve a lanzar.
	estado = `{"estado":"aplicada","numero":` + itoa(lb.Numero) + `,"detalle":"","cuando":"2026-12-02T11:00:00Z"}`
	if err := os.WriteFile(filepath.Join(r, rutaEstadoLineaBase), []byte(estado), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, e, _ := m.lineaBase(true, lb, nil, false); n != lb.Numero || e != "al-dia" || lanzadas() != 2 {
		t.Fatalf("%d %s", n, e)
	}
	// Una imagen más nueva que este nodo: nunca hacia atrás.
	r = applianceDePrueba(t, "APPLIANCE_VERSION=0.5.0\nLINEA_BASE="+itoa(lb.Numero+3)+"\n")
	if n, e, _ := o.maquina(r).lineaBase(true, lb, nil, false); n != lb.Numero+3 || e != "al-dia" || lanzadas() != 2 {
		t.Fatalf("%d %s", n, e)
	}
	// Sale en los hechos de la máquina.
	r = applianceDePrueba(t, "APPLIANCE_VERSION=0.4.0\n")
	h := o.maquina(r).Mirar("/opt/sugardaddy", nil)
	if h.LineaBase.Version != lb.Numero || h.LineaBase.Numero != 0 || h.LineaBase.Actualizacion != "lanzada" {
		t.Fatalf("%+v", h.LineaBase)
	}
}
