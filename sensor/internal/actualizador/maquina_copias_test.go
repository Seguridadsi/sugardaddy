// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Las unidades y el cron de las copias que pone el auxiliar son los de instalar.sh.
func TestLasCopiasSonLasDeInstalar(t *testing.T) {
	const dir = "/opt/sugardaddy"
	servicio, timer, cron := UnidadesCopias(dir)
	if inst := strings.ReplaceAll(heredoc(t, "/etc/systemd/system/sugardaddy-copias.service", "UNIDAD"), "$DIR", dir); inst != servicio {
		t.Fatalf("sugardaddy-copias.service differs from instalar.sh:\n%s\n---\n%s", inst, servicio)
	}
	if inst := heredoc(t, "/etc/systemd/system/sugardaddy-copias.timer", "UNIDAD"); inst != timer {
		t.Fatalf("sugardaddy-copias.timer differs from instalar.sh:\n%s\n---\n%s", inst, timer)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "despliegue", "nodo", "instalar.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`printf '([^']*)' "\$DIR" "\$DIR" > /etc/cron.d/sugardaddy-copias`).FindSubmatch(b)
	if m == nil {
		t.Fatal("instalar.sh no longer writes /etc/cron.d/sugardaddy-copias with printf")
	}
	inst := strings.ReplaceAll(strings.ReplaceAll(string(m[1]), `\n`, "\n"), "%s", dir)
	if inst != cron {
		t.Fatalf("the backup cron differs from instalar.sh:\n%q\n---\n%q", inst, cron)
	}
}

func raizCopias(t *testing.T, env string) string {
	t.Helper()
	r := t.TempDir()
	for _, d := range []string{"opt/sugardaddy", "run/systemd/system", "etc/systemd/system", "etc/cron.d"} {
		if err := os.MkdirAll(filepath.Join(r, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for n, c := range map[string]string{"opt/sugardaddy/copia.sh": "#!/bin/bash\n", "opt/sugardaddy/.env": env} {
		if err := os.WriteFile(filepath.Join(r, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// Un nodo instalado antes de las copias por defecto: se programan, una vez.
func TestCopiasSeProgramanSiFaltan(t *testing.T) {
	r := raizCopias(t, "CONSOLA_URL=https://x\n")
	o := &ordenes{hay: map[string]bool{"systemctl": true}}
	estado, detalle := o.maquina(r).copias("/opt/sugardaddy")
	if estado != CopiasProgramadas || !strings.Contains(detalle, "scheduled") {
		t.Fatalf("%s %s", estado, detalle)
	}
	servicio, timer, _ := UnidadesCopias("/opt/sugardaddy")
	for ruta, texto := range map[string]string{rutaServicioCopias: servicio, rutaTimerCopias: timer} {
		if b, err := os.ReadFile(filepath.Join(r, ruta)); err != nil || string(b) != texto {
			t.Fatalf("%s: %v\n%s", ruta, err, b)
		}
	}
	if strings.Join(o.llamadas, "|") != "systemctl daemon-reload|systemctl enable --now sugardaddy-copias.timer" {
		t.Fatalf("%q", o.llamadas)
	}
	// Ya programadas: no se toca nada.
	o.llamadas = nil
	if estado, detalle := o.maquina(r).copias("/opt/sugardaddy"); estado != PiezaPuesta || detalle != "" || len(o.llamadas) > 0 {
		t.Fatalf("%s %s %q", estado, detalle, o.llamadas)
	}
}

// Lo que el cliente ya tenga, aunque lo haya apagado, no se toca.
func TestCopiasDelClienteNoSeTocan(t *testing.T) {
	r := raizCopias(t, "")
	propio := "[Timer]\nOnCalendar=weekly\n"
	if err := os.WriteFile(filepath.Join(r, rutaTimerCopias), []byte(propio), 0o644); err != nil {
		t.Fatal(err)
	}
	o := &ordenes{hay: map[string]bool{"systemctl": true}}
	if estado, _ := o.maquina(r).copias("/opt/sugardaddy"); estado != PiezaPuesta || len(o.llamadas) > 0 {
		t.Fatalf("%s %q", estado, o.llamadas)
	}
	if b, _ := os.ReadFile(filepath.Join(r, rutaTimerCopias)); string(b) != propio {
		t.Fatalf("the customer's timer was changed:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(r, rutaServicioCopias)); err == nil {
		t.Fatal("no unit may be written next to the customer's")
	}
}

func TestCopiasApagadasAPropositoYSinScript(t *testing.T) {
	for _, v := range []string{"no", "0"} {
		r := raizCopias(t, "SUGARDADDY_COPIAS="+v+"\n")
		o := &ordenes{hay: map[string]bool{"systemctl": true}}
		if estado, _ := o.maquina(r).copias("/opt/sugardaddy"); estado != CopiasApagadas || len(o.llamadas) > 0 {
			t.Fatalf("%s: %s %q", v, estado, o.llamadas)
		}
	}
	// Un sensor remoto (sin copia.sh) o una carpeta rara: nada.
	r := raizCopias(t, "")
	os.Remove(filepath.Join(r, "opt/sugardaddy/copia.sh"))
	o := &ordenes{hay: map[string]bool{"systemctl": true}}
	for _, nodo := range []string{"/opt/sugardaddy", "../etc", ""} {
		if estado, _ := o.maquina(r).copias(nodo); estado != PiezaNoAplica || len(o.llamadas) > 0 {
			t.Fatalf("%q: %s %q", nodo, estado, o.llamadas)
		}
	}
}

// Sin systemd, el cron de instalar.sh.
func TestCopiasConCron(t *testing.T) {
	r := raizCopias(t, "")
	os.RemoveAll(filepath.Join(r, "run/systemd"))
	o := &ordenes{hay: map[string]bool{}}
	if estado, _ := o.maquina(r).copias("/opt/sugardaddy"); estado != CopiasProgramadas {
		t.Fatal(estado)
	}
	_, _, cron := UnidadesCopias("/opt/sugardaddy")
	if b, _ := os.ReadFile(filepath.Join(r, rutaCronCopias)); string(b) != cron {
		t.Fatalf("%s", b)
	}
	if fi, err := os.Stat(filepath.Join(r, "opt/sugardaddy/copias")); err != nil || !fi.IsDir() {
		t.Fatal("the cron line logs into copias/: it must exist")
	}
}

func TestCopiasFallaSiSystemdFalla(t *testing.T) {
	r := raizCopias(t, "")
	o := &ordenes{hay: map[string]bool{"systemctl": true}, salidas: map[string]string{"systemctl enable": "boom"}, fallos: map[string]bool{"systemctl enable": true}}
	if estado, detalle := o.maquina(r).copias("/opt/sugardaddy"); estado != PiezaFallo || !strings.Contains(detalle, "boom") {
		t.Fatalf("%s %s", estado, detalle)
	}
}
