// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

func TestCadaContenedorLlevaSuSensor(t *testing.T) {
	s := plan.TrampaPlan{
		ID:         "ssh-backup",
		Parametros: map[string]any{"nombre": "srv01"},
		Manifiesto: plan.Manifiesto{
			Contenedor:  &plan.Contenedor{Imagen: "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", Entorno: map[string]any{"H": "${nombre}"}, Escribibles: []string{"/var"}, Registros: "/log"},
			Aislamiento: &plan.Aislamiento{SoloLectura: true, CPU: 0.5, MemoriaMb: 64},
		},
	}
	cfg, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "servidores", "", s, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	et := cfg["Labels"].(map[string]string)
	if et[etiquetaSensor] != "servidores" || et[etiquetaTrampa] != "ssh-backup" {
		t.Fatalf("etiquetas: %v", et)
	}
	montajes := cfg["HostConfig"].(map[string]any)["Mounts"].([]map[string]any)
	if montajes[1]["Source"] != "sd-servidores-ssh-backup-0" {
		t.Fatalf("el volumen debe llevar el sensor para no chocar con otro: %v", montajes[1]["Source"])
	}
	if cfg["Env"].([]string)[0] != "H=srv01" {
		t.Fatalf("parámetro no sustituido: %v", cfg["Env"])
	}
	hc := cfg["HostConfig"].(map[string]any)
	if hc["ReadonlyRootfs"] != true || hc["CapDrop"].([]string)[0] != "ALL" {
		t.Fatalf("el endurecimiento mínimo no puede faltar: %v", hc)
	}
}

// Toda trampa sale con tope de memoria (sin swap de más), de procesos y de CPU, y
// con menos peso de CPU que los servicios del nodo; también si su manifiesto no
// dice CPU (plan de fortificación §2.6).
func TestTrampaSiempreConTopes(t *testing.T) {
	for _, c := range []struct {
		cpu  float64
		nano int64
	}{{0.25, 250_000_000}, {0, 500_000_000}} {
		s := plan.TrampaPlan{ID: "redis-1", Manifiesto: plan.Manifiesto{
			Contenedor:  &plan.Contenedor{Imagen: "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", Registros: "/log"},
			Aislamiento: &plan.Aislamiento{CPU: c.cpu, MemoriaMb: 64},
		}}
		cfg, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		hc := cfg["HostConfig"].(map[string]any)
		if hc["NanoCpus"] != c.nano || hc["Memory"] != int64(64<<20) || hc["MemorySwap"] != hc["Memory"] ||
			hc["PidsLimit"] != 256 || hc["CpuShares"] != int64(256) {
			t.Fatalf("cpu %v: topes %v %v %v %v %v", c.cpu, hc["NanoCpus"], hc["Memory"], hc["MemorySwap"], hc["PidsLimit"], hc["CpuShares"])
		}
	}
}

func TestLicenciaSeMontaDeSoloLectura(t *testing.T) {
	s := plan.TrampaPlan{
		ID: "mysql-1",
		Manifiesto: plan.Manifiesto{
			Contenedor:  &plan.Contenedor{Imagen: "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", Registros: "/log"},
			Aislamiento: &plan.Aislamiento{CPU: 0.5, MemoriaMb: 64},
		},
	}
	// Con licencia: va montada de solo lectura en la ruta fija.
	cfg, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "/d/licencia.json", s, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	montajes := cfg["HostConfig"].(map[string]any)["Mounts"].([]map[string]any)
	var lic map[string]any
	for _, m := range montajes {
		if m["Target"] == rutaLicenciaTrampa {
			lic = m
		}
	}
	if lic == nil {
		t.Fatalf("la licencia debería montarse en %s: %v", rutaLicenciaTrampa, montajes)
	}
	if lic["Source"] != "/d/licencia.json" || lic["ReadOnly"] != true || lic["Type"] != "bind" {
		t.Fatalf("la licencia tiene que entrar de solo lectura por bind: %v", lic)
	}
	// Sin licencia: no se monta nada (edición gratis).
	cfg2, _, _ := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "", s, false, nil)
	for _, m := range cfg2["HostConfig"].(map[string]any)["Mounts"].([]map[string]any) {
		if m["Target"] == rutaLicenciaTrampa {
			t.Fatal("sin licencia no se debe montar nada")
		}
	}
	// SEN-9: una trampa que el plan dice que no es de pago (Cowrie, las gratis)
	// no la lleva; una de pago, sí; sin el campo (consola anterior), todas.
	monta := func(lic *bool) bool {
		x := s
		x.Licencia = lic
		cfg, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "/d/licencia.json", x, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range cfg["HostConfig"].(map[string]any)["Mounts"].([]map[string]any) {
			if m["Target"] == rutaLicenciaTrampa {
				return true
			}
		}
		return false
	}
	si, no := true, false
	if monta(&no) || !monta(&si) || !monta(nil) {
		t.Fatalf("gratis %v, de pago %v, sin decir %v", monta(&no), monta(&si), monta(nil))
	}
}

func TestPuertosEntornoYFicherosDelFormulario(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"puertos": [
			{"interno": 2222, "expuesto": "${ssh}", "protocolo": "tcp"},
			{"interno": 2223, "expuesto": "${tel}", "protocolo": "tcp", "si": "telnet"},
			{"interno": 80, "expuesto": 80, "protocolo": "tcp"}
		],
		"entorno": {"V": {"segun": "sistema", "valores": {"debian-12": "OpenSSH_9.2", "centos-7": "OpenSSH_7.4"}}},
		"ficheros": [{"destino": "/etc/sd/userdb.txt", "contenido": "${accesos}"}]
	}`), &c); err != nil {
		t.Fatal(err)
	}
	datos := t.TempDir()
	s := plan.TrampaPlan{
		ID:         "ssh-2",
		Parametros: map[string]any{"ssh": float64(22), "tel": float64(23), "telnet": "no", "sistema": "centos-7", "accesos": "root:x:*"},
		Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.5, MemoriaMb: 64}},
	}
	cfg, donde, err := config(Opciones{Datos: datos, Escucha: "0.0.0.0", Desplazar: 2200}, "servidores", "", s, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	// El del parámetro, tal cual; el fijo, desplazado; Telnet, apagado.
	if len(donde) != 2 || donde[0] != "0.0.0.0:22" || donde[1] != "0.0.0.0:2280" {
		t.Fatalf("puertos: %v", donde)
	}
	if env := cfg["Env"].([]string); len(env) != 1 || env[0] != "V=OpenSSH_7.4" {
		t.Fatalf("entorno según el sistema: %v", env)
	}
	b, err := os.ReadFile(filepath.Join(datos, "config", "ssh-2", "0"))
	if err != nil || string(b) != "root:x:*" {
		t.Fatalf("fichero de accesos: %q %v", b, err)
	}
	antes := huella(cfg)
	s.Parametros["accesos"] = "root:x:!root"
	cfg2, _, _ := config(Opciones{Datos: datos, Escucha: "0.0.0.0", Desplazar: 2200}, "servidores", "", s, false, nil)
	if huella(cfg2) == antes {
		t.Fatal("cambiar las contraseñas tiene que rehacer el contenedor")
	}
}

// En un Ubuntu de serie el resolvedor del sistema tiene 127.0.0.53:53: un DNS
// en 0.0.0.0:53 no arrancaría («address already in use»). Con EnLaRed, ese
// puerto se publica en la IP de red de la máquina; los demás, como siempre.
func TestPuertoLocalSePublicaEnLaIPDeRed(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"puertos": [
			{"interno": 1053, "expuesto": 53, "protocolo": "udp"},
			{"interno": 1123, "expuesto": 123, "protocolo": "udp"}
		]
	}`), &c); err != nil {
		t.Fatal(err)
	}
	s := plan.TrampaPlan{
		ID:         "dns",
		Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
	}
	enLaRed := func(proto string, puerto int) []string {
		if proto == "udp" && puerto == 53 {
			return []string{"10.0.0.4", "192.168.1.4"}
		}
		return nil
	}
	o := Opciones{Datos: t.TempDir(), Escucha: "0.0.0.0", EnLaRed: enLaRed}
	cfg, donde, err := config(o, "local", "", s, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if quiero := []string{"10.0.0.4:53", "192.168.1.4:53", "0.0.0.0:123"}; !reflect.DeepEqual(donde, quiero) {
		t.Fatalf("donde: %v, quiero %v", donde, quiero)
	}
	enlaces := cfg["HostConfig"].(map[string]any)["PortBindings"].(map[string]any)["1053/udp"].([]map[string]string)
	if len(enlaces) != 2 || enlaces[0]["HostIp"] != "10.0.0.4" || enlaces[1]["HostIp"] != "192.168.1.4" {
		t.Fatalf("enlaces del 53: %v", enlaces)
	}
	// Cambiar dónde se publica rehace el contenedor.
	o.EnLaRed = nil
	cfg2, _, _ := config(o, "local", "", s, false, nil)
	if huella(cfg2) == huella(cfg) {
		t.Fatal("publicar en otra dirección tiene que rehacer el contenedor")
	}
	// Con una Escucha concreta (no 0.0.0.0) manda la Escucha.
	o.Escucha, o.EnLaRed = "10.9.9.9", enLaRed
	_, donde, _ = config(o, "local", "", s, false, nil)
	if donde[0] != "10.9.9.9:53" {
		t.Fatalf("con Escucha fija: %v", donde)
	}
}

// ${sd.ipsAnfitrion} lo rellena el sensor (SEN-7): la IP de escucha si es una,
// las de las interfaces de la máquina si escucha en todas, y vacío si aún no las
// sabe. Sin esto la trampa anunciaría la IP interna de Docker.
func TestHuecoIPsAnfitrion(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"IPS": "${sd.ipsAnfitrion}"}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	s := plan.TrampaPlan{
		ID:         "camara",
		Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
	}
	for _, caso := range []struct {
		o      Opciones
		quiero string
	}{
		{Opciones{Escucha: "0.0.0.0", Direcciones: []string{"10.0.0.4", "192.168.1.4"}}, "IPS=10.0.0.4,192.168.1.4"},
		{Opciones{Escucha: "10.9.9.9", Direcciones: []string{"10.0.0.4"}}, "IPS=10.9.9.9"},
		{Opciones{Escucha: "0.0.0.0"}, "IPS="},
	} {
		caso.o.Datos = t.TempDir()
		cfg, _, err := config(caso.o, "local", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if env := cfg["Env"].([]string); len(env) != 1 || env[0] != caso.quiero {
			t.Fatalf("con %+v: %v, quiero %s", caso.o, env, caso.quiero)
		}
	}
}

// ${sd.marca} es la clave de marca que manda la consola para esa trampa
// (plan.TrampaPlan.Marca). Lo que no sea 64 hex en minúscula no llega al
// entorno: una consola rara no puede colar nada por ahí.
func TestHuecoMarca(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"MARCA": "${sd.marca}"}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	buena := strings.Repeat("0a", 32)
	for _, caso := range []struct{ marca, quiero string }{
		{buena, "MARCA=" + buena},
		{"", "MARCA="},
		{strings.ToUpper(buena), "MARCA="},
		{buena[:62] + "\nX=1", "MARCA="},
	} {
		s := plan.TrampaPlan{
			ID: "portal", Marca: caso.marca,
			Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
		}
		cfg, _, err := config(Opciones{Datos: t.TempDir()}, "local", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if env := cfg["Env"].([]string); len(env) != 1 || env[0] != caso.quiero {
			t.Fatalf("con %q: %v, quiero %s", caso.marca, env, caso.quiero)
		}
	}
}

// ${sd.migas}: solo la forma cerrada «modulo,ip,puerto;…» llega a la trampa.
func TestHuecoMigas(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"MIGAS": "${sd.migas}"}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	for _, caso := range []struct{ migas, quiero string }{
		{"cowrie,10.0.0.4,2222;smb,10.0.0.4,445", "MIGAS=cowrie,10.0.0.4,2222;smb,10.0.0.4,445"},
		{"mysql,2001:db8::1,3306", "MIGAS=mysql,2001:db8::1,3306"},
		{"", "MIGAS="},
		{"cowrie,10.0.0.4,99999", "MIGAS="},
		{"cowrie,no-es-ip,22", "MIGAS="},
		{"Cowrie,10.0.0.4,22", "MIGAS="},
		{"cowrie,10.0.0.4,22\nX=1", "MIGAS="},
		{"cowrie,10.0.0.4,22;", "MIGAS="},
	} {
		s := plan.TrampaPlan{
			ID: "portal", Migas: caso.migas,
			Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
		}
		cfg, _, err := config(Opciones{Datos: t.TempDir()}, "local", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if env := cfg["Env"].([]string); len(env) != 1 || env[0] != caso.quiero {
			t.Fatalf("con %q: %v, quiero %s", caso.migas, env, caso.quiero)
		}
	}
}

// ${sd.accesos}: las claves nunca llegan a la trampa. Con claves de 64 hex separadas
// por comas, la trampa recibe la ruta del socket del sensor en su carpeta de
// registros; si no, nada.
func TestHuecoAccesos(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"ACCESOS": "${sd.accesos}"}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	k := strings.Repeat("ab", 32)
	muchas := strings.TrimSuffix(strings.Repeat(k+",", maxAccesos+1), ",")
	for _, caso := range []struct{ accesos, quiero string }{
		{k, "ACCESOS=/log/.accesos.sock"},
		{k + "," + strings.Repeat("0", 64), "ACCESOS=/log/.accesos.sock"},
		{"", "ACCESOS="},
		{k + ",", "ACCESOS="},
		{strings.ToUpper(k), "ACCESOS="},
		{k[:62], "ACCESOS="},
		{k + "\nX=1", "ACCESOS="},
		{muchas, "ACCESOS="},
	} {
		s := plan.TrampaPlan{
			ID: "ftp", Accesos: caso.accesos,
			Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
		}
		cfg, _, err := config(Opciones{Datos: t.TempDir()}, "local", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if env := cfg["Env"].([]string); len(env) != 1 || env[0] != caso.quiero {
			t.Fatalf("con %q: %v, quiero %s", caso.accesos, env, caso.quiero)
		}
	}
}

// ${sd.mundo}: solo la forma cerrada llega a la trampa.
func TestHuecoMundo(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"MUNDO": "${sd.mundo}"}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	bueno := "d=acme.es;e=Acme;p=jgarcia/Juan Garcia,mlopez/Marta Lopez;h=db/acme-db03/10.0.0.5/3306/webapp/SolMar1234!,ssh/acme-app02/10.0.0.5/2222/jgarcia/Pino4321#;a=svc_intranet/Faro9999@"
	for _, caso := range []struct{ mundo, quiero string }{
		{bueno, "MUNDO=" + bueno},
		{"d=corp.local;e=;p=jgarcia/Juan Garcia;h=;a=jgarcia/Clave1!", "MUNDO=d=corp.local;e=;p=jgarcia/Juan Garcia;h=;a=jgarcia/Clave1!"},
		{"", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=", "MUNDO="},
		{"d=acme.es;e=Acme;p=;h=;a=u/c", "MUNDO="},
		{"d=acme.es;e=Ac$me;p=a/B;h=;a=u/c", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=db/x/10.0.0.5/99999/u/c;a=u/c", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=db/x/no-ip/22/u/c;a=u/c", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=db/x/10.0.0.5/22;a=u/c", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=;a=u/c$x", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B\nX=1;h=;a=u/c", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/B;h=;a=u/c;x=1", "MUNDO="},
		{"d=acme.es;e=Acme;p=a/Bé;h=;a=u/c", "MUNDO="},
	} {
		s := plan.TrampaPlan{
			ID: "web", Mundo: caso.mundo,
			Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
		}
		cfg, _, err := config(Opciones{Datos: t.TempDir()}, "local", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if env := cfg["Env"].([]string); len(env) != 1 || env[0] != caso.quiero {
			t.Fatalf("con %q: %v, quiero %s", caso.mundo, env, caso.quiero)
		}
	}
}

// Una trampa que pide una sola dirección de la máquina (plan.TrampaPlan.Escucha)
// se publica solo en ella: ni en las demás ni donde diga EnLaRed. Así dos trampas
// con el mismo puerto caben en una máquina con varias IP, cada una en la suya.
func TestTrampaConDireccionPropiaDeLaMaquina(t *testing.T) {
	var c plan.Contenedor
	if err := json.Unmarshal([]byte(`{
		"imagen": "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", "registros": "/log",
		"entorno": {"IPS": "${sd.ipsAnfitrion}"},
		"puertos": [{"interno": 8443, "expuesto": 443, "protocolo": "tcp"}]
	}`), &c); err != nil {
		t.Fatal(err)
	}
	trampa := func(id, escucha string) plan.TrampaPlan {
		return plan.TrampaPlan{
			ID: id, Escucha: escucha,
			Manifiesto: plan.Manifiesto{Contenedor: &c, Aislamiento: &plan.Aislamiento{CPU: 0.25, MemoriaMb: 128}},
		}
	}
	todas := func(string, int) []string { return []string{"10.50.0.4", "10.50.0.5", "10.50.0.6"} }
	o := Opciones{Datos: t.TempDir(), Escucha: "0.0.0.0", EnLaRed: todas, Direcciones: []string{"10.50.0.4", "10.50.0.5", "10.50.0.6"}}

	cfg, donde, err := config(o, "s", "", trampa("vpn", "10.50.0.5"), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(donde, []string{"10.50.0.5:443"}) {
		t.Fatalf("donde: %v", donde)
	}
	enlaces := cfg["HostConfig"].(map[string]any)["PortBindings"].(map[string]any)["8443/tcp"].([]map[string]string)
	if len(enlaces) != 1 || enlaces[0]["HostIp"] != "10.50.0.5" || enlaces[0]["HostPort"] != "443" {
		t.Fatalf("enlaces: %v", enlaces)
	}
	// Lo que anuncia de sí misma es su dirección, no todas las de la máquina.
	if e := cfg["Env"].([]string); !slices.Contains(e, "IPS=10.50.0.5") {
		t.Fatalf("entorno: %v", e)
	}
	// Otra trampa, mismo puerto, otra dirección: no comparten enlace.
	_, donde2, err := config(o, "s", "", trampa("copias", "10.50.0.6"), false, nil)
	if err != nil || !reflect.DeepEqual(donde2, []string{"10.50.0.6:443"}) {
		t.Fatalf("la segunda: %v %v", donde2, err)
	}
	// Sin dirección propia, como siempre.
	_, donde3, _ := config(o, "s", "", trampa("todas", ""), false, nil)
	if len(donde3) != 3 {
		t.Fatalf("sin dirección propia: %v", donde3)
	}
	// Cambiarle la dirección rehace el contenedor.
	cfgOtra, _, _ := config(o, "s", "", trampa("vpn", "10.50.0.6"), false, nil)
	if huella(cfgOtra) == huella(cfg) {
		t.Fatal("cambiar la dirección tiene que rehacer el contenedor")
	}

	// La dirección viene de la consola y no va firmada: solo valen las de la máquina.
	for _, mala := range []string{"10.99.0.1", "127.0.0.1", "0.0.0.0", "::1", "fe80::1", "no-es-ip", "10.50.0.5/24", "172.17.0.1"} {
		_, _, err := config(o, "s", "", trampa("x", mala), false, nil)
		var conCodigo *errorConCodigo
		if !errors.As(err, &conCodigo) || conCodigo.codigo != CodigoEscucha {
			t.Fatalf("%q tenía que rechazarse con %s: %v", mala, CodigoEscucha, err)
		}
	}
	// Sin direcciones medidas no se publica «en todas»: es un error que se arregla solo al medirlas.
	sin := o
	sin.Direcciones = nil
	if _, _, err := config(sin, "s", "", trampa("x", "10.50.0.5"), false, nil); err == nil {
		t.Fatal("sin direcciones medidas no puede publicarse")
	}
	// Un sensor que publica en una dirección fija solo admite esa.
	fija := o
	fija.Escucha = "10.50.0.4"
	if _, _, err := config(fija, "s", "", trampa("x", "10.50.0.5"), false, nil); err == nil {
		t.Fatal("con escucha fija, otra dirección no vale")
	}
	if _, donde, err := config(fija, "s", "", trampa("x", "10.50.0.4"), false, nil); err != nil || donde[0] != "10.50.0.4:443" {
		t.Fatalf("con escucha fija, la misma: %v %v", donde, err)
	}
}

// S-05 (auditoría del 2026-11-24): una imagen del manifiesto que no es una referencia de
// imagen no llega al motor, con su código estable.
func TestImagenQueNoEsReferenciaSeRechaza(t *testing.T) {
	for _, mala := range []string{"--privileged", "x y", "X@sha256:1", "a/../b"} {
		s := plan.TrampaPlan{ID: "t", Manifiesto: plan.Manifiesto{
			Contenedor:  &plan.Contenedor{Imagen: mala, Registros: "/log"},
			Aislamiento: &plan.Aislamiento{CPU: 0.5, MemoriaMb: 64},
		}}
		_, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "", s, false, nil)
		var c *errorConCodigo
		if !errors.As(err, &c) || c.codigo != CodigoImagen {
			t.Fatalf("%q: %v", mala, err)
		}
	}
}

// Un manifiesto sin tope de memoria, o con uno desmesurado, no deja a la trampa sin límite: Docker
// entiende 0 como ilimitado.
func TestTopesDeMemoriaYCPUAcotados(t *testing.T) {
	for _, c := range []struct {
		cpu, nano float64
		mb        int
		memoria   int64
	}{
		{0.5, 0.5, 0, 128 << 20},
		{0.5, 0.5, -5, 128 << 20},
		{0.5, 0.5, 1 << 30, 1024 << 20},
		{1e9, 2, 64, 64 << 20},
	} {
		s := plan.TrampaPlan{ID: "redis-1", Manifiesto: plan.Manifiesto{
			Contenedor:  &plan.Contenedor{Imagen: "x@sha256:3100000000000000000000000000000000000000000000000000000000000000", Registros: "/log"},
			Aislamiento: &plan.Aislamiento{CPU: c.cpu, MemoriaMb: c.mb},
		}}
		cfg, _, err := config(Opciones{Datos: "/d", Escucha: "127.0.0.1"}, "s", "", s, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		hc := cfg["HostConfig"].(map[string]any)
		if hc["Memory"] != c.memoria || hc["MemorySwap"] != c.memoria || hc["NanoCpus"] != int64(c.nano*1e9) {
			t.Errorf("cpu %v mb %d: Memory %v, Swap %v, NanoCpus %v", c.cpu, c.mb, hc["Memory"], hc["MemorySwap"], hc["NanoCpus"])
		}
	}
}

// Un puerto fijo fuera de rango no se publica.
func TestPuertoFijoFueraDeRango(t *testing.T) {
	rellenar := func(s string) string { return s }
	for _, c := range []struct {
		e    any
		vale bool
	}{{float64(80), true}, {float64(0), false}, {float64(-1), false}, {float64(70000), false}, {float64(65535), true}, {"8080", true}, {"0", false}, {"65536", false}} {
		if _, err := puerto(c.e, rellenar, 0); (err == nil) != c.vale {
			t.Errorf("puerto %v: err %v", c.e, err)
		}
	}
}
