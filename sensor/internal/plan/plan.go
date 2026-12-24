// SPDX-License-Identifier: AGPL-3.0-only

// Package plan es lo que la consola le pide al sensor: qué trampas tener en
// marcha y con qué parámetros. Es un subconjunto del manifiesto del contrato;
// el sensor ignora lo que no necesita.
package plan

import "encoding/json"

// Toque es una conexión de prueba a una trampa. Codigo es lo que se pone en
// sus eventos; IPs, las de esta máquina con las que puede llegar a la trampa.
type Toque struct {
	ID        string   `json:"id"`
	Trampa    string   `json:"trampa"`
	Direccion string   `json:"direccion"`
	Puerto    int      `json:"puerto"`
	Codigo    string   `json:"codigo"`
	IPs       []string `json:"ips,omitempty"`
}

type Plan struct {
	Sensor     string       `json:"sensor"`
	UltimoHash string       `json:"ultimoHash"`
	Trampas    []TrampaPlan `json:"trampas"`
	// Licencia es el sobre firmado de la licencia de pago ({licencia, firma}),
	// tal cual lo guardó la consola. El sensor no la verifica (es abierto): la
	// pasa opaca y la monta de solo lectura en cada trampa de pago, que es quien
	// la comprueba al arrancar (modulos/comun/licencia). Vacía si el nodo no
	// tiene licencia (edición gratis); una consola anterior no la manda.
	Licencia json.RawMessage `json:"licencia,omitempty"`
	// Toques son las conexiones de prueba que pide «Prueba mi detección» y se
	// hacen una vez (ver cmd/sensor/toques.go). Una consola anterior no los manda.
	Toques []Toque `json:"toques,omitempty"`
	// IgnorarPropio pide no registrar lo que venga de la dirección de red de la propia
	// máquina del sensor (ver cmd/sensor/propio.go), salvo lo de las trampas de
	// RegistrarSiempre: las que tienen una prueba abierta o reciben la señal de un cebo.
	// Una consola anterior no lo manda, y se registra todo.
	IgnorarPropio    bool     `json:"ignorarPropio,omitempty"`
	RegistrarSiempre []string `json:"registrarSiempre,omitempty"`
	// IPPublicaEn es la dirección (https) a la que el sensor pregunta por dónde sale a
	// internet: contesta con la IP desde la que le llega la petición (ver
	// cmd/sensor/ip_publica.go). Vacía, o una consola anterior: no pregunta.
	IPPublicaEn string `json:"ipPublicaEn,omitempty"`
	// Simulacion: el ejercicio de simulación de adversarios en curso (solo Cloud,
	// docs/diseno/simulador.md). nil, o una consola anterior: ninguno, y el sensor
	// retira el simulador que hubiera.
	Simulacion *Simulacion `json:"simulacion,omitempty"`
	// Senuelos es el nombre de Trampas en las consolas anteriores a la 0.8.0.
	Senuelos    []TrampaPlan `json:"senuelos"`
	Descartados []struct {
		ID     string `json:"id"`
		Motivo string `json:"motivo"`
	} `json:"descartados"`
	// Admite: lo nuevo que la consola acepta en lo que le manda el sensor.
	// Una consola que no lo dice no acepta nada nuevo.
	Admite []string `json:"admite,omitempty"`
}

// OrigenOculta: la consola acepta origen.oculta en los eventos (desde la 0.13.1).
const OrigenOculta = "origen.oculta"

// Artefactos: la consola guarda la COPIA de los ficheros que captura una trampa
// (el binario que el atacante mandó traer o dejó) y pide al sensor que se la
// suba. Solo lo anuncia si el nodo activó la captura (opt-in, por defecto no;
// ver docs/diseno/captura-artefactos.md). Un sensor solo saca binarios del
// contenedor y los sube si la consola lo admite: sin esto, no toca nada.
const Artefactos = "artefactos"

// Grabaciones: la consola guarda la grabación de la terminal de una sesión (el
// ttylog de Cowrie) para repetirla tecla a tecla. El sensor solo saca el
// fichero del contenedor y lo sube si la consola lo admite; la grabación en sí
// la enciende el parámetro grabarSesion de la trampa (apagado de serie). Ver
// docs/diseno/grabacion-sesiones.md.
const Grabaciones = "grabaciones"

// Acepta dice si la consola admite algo nuevo en lo que le manda el sensor.
func (p *Plan) Acepta(que string) bool {
	if p == nil {
		return false
	}
	for _, a := range p.Admite {
		if a == que {
			return true
		}
	}
	return false
}

type TrampaPlan struct {
	ID         string         `json:"id"`
	Nombre     string         `json:"nombre"`
	Manifiesto Manifiesto     `json:"manifiesto"`
	Parametros map[string]any `json:"parametros"`
	// Licencia dice si la trampa es de pago y lee la licencia (SEN-9): a las
	// demás no se les monta. nil (una consola anterior no lo manda): a todas.
	Licencia *bool `json:"licencia,omitempty"`
	// Escucha es la dirección de la máquina, de las varias que tenga, en la que
	// se publican los puertos de esta trampa y solo en ella. Vacía (o una
	// consola anterior, que no lo manda): en todas, como siempre. Va fuera del
	// manifiesto, que es lo firmado: el sensor la comprueba contra las
	// direcciones que él mismo ha medido (despliegue.config).
	Escucha string `json:"escucha,omitempty"`
	// Marca es la clave (64 hex) con que la trampa marca los secretos cebo que
	// reparte, para que la consola reconozca dónde reaparecen. Rellena
	// ${sd.marca}; no va en el manifiesto. Vacía (una consola anterior): la
	// trampa no marca.
	Marca string `json:"marca,omitempty"`
	// Migas son las demás trampas del sensor, para la que las nombra en sus
	// documentos («modulo,direccion,puerto;…»). Rellena ${sd.migas}; el sensor
	// solo deja pasar ese formato. Vacía (una consola anterior): ninguna.
	Migas string `json:"migas,omitempty"`
	// Mundo es la empresa simulada común a las trampas del sensor (dejar actuar):
	// «d=dominio;e=Empresa;p=usuario/Nombre,…;h=clase/nombre/ip/puerto,…».
	// Rellena ${sd.mundo}; el sensor solo deja pasar esa forma. Vacío (una
	// consola anterior): la trampa usa su propio mundo.
	Mundo string `json:"mundo,omitempty"`
	// Accesos son las claves (64 hex, separadas por comas, hasta 32) de las
	// trampas del nodo que reparten accesos cebo (Tmp- de las migas, las
	// credenciales del portal de agentes, los ficheros cebo). Se quedan en el
	// sensor (internal/accesos): ${sd.accesos} es la ruta del socket por el que
	// la trampa de destino pregunta si un acceso salió de verdad de una trampa del
	// nodo. Vacío (una consola anterior): no acepta ninguno, y el intento es un
	// inicio de sesión fallido más.
	Accesos string `json:"accesos,omitempty"`
}

type Manifiesto struct {
	ID   string `json:"id"`
	Tipo string `json:"tipo"`
	// SensorMinimo: la consola no manda la trampa a sensores más viejos.
	SensorMinimo string      `json:"sensorMinimo,omitempty"`
	Contenedor   *Contenedor `json:"contenedor"`
	// Red es el modo de red «IP propia» (docs/diseno/red.md): la trampa no
	// va en el puente aislado, sino con su propia IP en el segmento del
	// cliente. nil: el modo de siempre de las 41.
	Red         *RedTrampa   `json:"red,omitempty"`
	Aislamiento *Aislamiento `json:"aislamiento"`
	Eventos     Eventos      `json:"eventos"`
}

// RedTrampa es el bloque red del manifiesto v1 que el sensor recibe.
type RedTrampa struct {
	Modo string `json:"modo"`
	// Capturar son los rangos (CIDR IPv4 por comas, ya sustituidos) que la
	// trampa puede leer del enlace: el sensor compila el BPF que solo deja
	// pasar ese tráfico y solo entonces concede NET_RAW. Vacío: sin NET_RAW.
	Capturar string `json:"capturar,omitempty"`
}

type Contenedor struct {
	Imagen  string `json:"imagen"`
	Puertos []struct {
		Interno int `json:"interno"`
		// Expuesto es un número fijo o "${parametro}".
		Expuesto  any    `json:"expuesto"`
		Protocolo string `json:"protocolo"`
		// Si es el parámetro que enciende el puerto (yes o true).
		Si string `json:"si"`
	} `json:"puertos"`
	// Cada valor es un texto con ${parametro} o {segun, valores}.
	Entorno  map[string]any `json:"entorno"`
	Ficheros []struct {
		Destino   string `json:"destino"`
		Contenido string `json:"contenido"`
	} `json:"ficheros"`
	Escribibles []string `json:"escribibles"`
	Registros   string   `json:"registros"`
	// Toque: cómo lo toca el sensor en «Prueba mi detección» y el canario
	// (toques.go). nil: abre y cierra una conexión TCP.
	Toque *ToqueManifiesto `json:"toque,omitempty"`
}

// ToqueManifiesto: la petición del protocolo de la trampa (http, https, tls o
// dns) y, con http o https, la ruta del GET.
type ToqueManifiesto struct {
	Protocolo string `json:"protocolo"`
	Ruta      string `json:"ruta,omitempty"`
}

type Aislamiento struct {
	Salida      bool    `json:"salida"`
	SoloLectura bool    `json:"soloLectura"`
	CPU         float64 `json:"cpu"`
	MemoriaMb   int     `json:"memoriaMb"`
}

type Eventos struct {
	Fuente struct {
		Tipo string `json:"tipo"`
		Ruta string `json:"ruta"`
	} `json:"fuente"`
	Formato string `json:"formato"`
	Campos  struct {
		Cuando  string `json:"cuando"`
		IP      string `json:"ip"`
		Puerto  string `json:"puerto"`
		Usuario string `json:"usuario"`
		Equipo  string `json:"equipo"`
	} `json:"campos"`
	Accion struct {
		Campo      string            `json:"campo"`
		Valores    map[string]string `json:"valores"`
		PorDefecto string            `json:"porDefecto"`
		Ignorar    []string          `json:"ignorar"`
	} `json:"accion"`
	Severidad struct {
		PorDefecto string            `json:"porDefecto"`
		PorAccion  map[string]string `json:"porAccion"`
		PorValor   map[string]string `json:"porValor"`
		// PorCampo: severidad según el valor de otro campo (p. ej. el CVE que se
		// intenta explotar). Gana a las anteriores. Desde la 0.13.
		PorCampo *SegunCampo `json:"porCampo,omitempty"`
	} `json:"severidad"`
	ConexionEstablecida bool `json:"conexionEstablecida"`
	// ConexionPorCampo: si hay sesión completa según el valor de un campo (p.
	// ej. tcp sí, udp no: por UDP el origen se puede falsificar). Si el valor
	// no está en la lista, vale ConexionEstablecida; si la línea no trae el
	// campo, no hay sesión completa (desde la 0.24.3). Desde la 0.13; un sensor
	// anterior lo ignora y usa ConexionEstablecida.
	ConexionPorCampo *SegunCampoBool `json:"conexionPorCampo,omitempty"`
	Detalle          []string        `json:"detalle"`
}

type SegunCampo struct {
	Campo   string            `json:"campo"`
	Valores map[string]string `json:"valores"`
}

type SegunCampoBool struct {
	Campo   string          `json:"campo"`
	Valores map[string]bool `json:"valores"`
}

// Simulacion es un ejercicio contra las trampas del propio nodo (docs/diseno/simulador.md).
// La consola dice qué prueba (del catálogo firmado), contra qué trampas del plan y hasta
// cuándo; el sensor saca él mismo los destinos de su plan, y sd-motor solo crea el
// simulador con la orden de activación firmada fuera del panel.
type Simulacion struct {
	// Ejercicio: su id en la consola (uuid).
	Ejercicio string `json:"ejercicio"`
	// Marca: 16 hex al azar, por ejercicio. Va en lo que manda el simulador (usuario,
	// agente, versión del cliente SSH) y con ella el sensor reconoce sus eventos.
	Marca string `json:"marca"`
	// Hasta: RFC 3339. Como mucho 4 horas: después el simulador no existe.
	Hasta     string               `json:"hasta"`
	Prueba    Prueba               `json:"prueba"`
	Objetivos []ObjetivoSimulacion `json:"objetivos"`
	// Alcance: la fase 4. Con él, el ejercicio ataca equipos reales del cliente dentro del
	// alcance autorizado (rangos y puertos aprobados), con cuentas de prueba; Objetivos no se
	// usa. Vacío: fase 3 (solo las trampas del propio nodo, por Objetivos).
	Alcance *AlcanceSimulacion `json:"alcance,omitempty"`
	// Rele: la baliza (forma baliza-c2). Con él, el ejercicio no ataca al alcance sino que
	// late hacia el relé de Sugardaddy: su nombre y sus IPv4 ya resueltas por la consola (las
	// que abre el cortafuegos del simulador). El resto de formas no lo llevan.
	Rele *ReleSimulacion `json:"rele,omitempty"`
	// Orden: la orden de activación firmada con la clave `delegaciones`, tal cual
	// ({orden, firma, firmas}). El sensor no la verifica: la pasa a sd-motor.
	Orden json.RawMessage `json:"orden,omitempty"`
	// ClaveRegistro: con ella el simulador marca los secretos en su registro exacto
	// (SD_CLAVE_REGISTRO, 64 hex). Sin ella, el simulador no tapa nada que no sepa tapar solo.
	ClaveRegistro string `json:"claveRegistro,omitempty"`
}

// ObjetivoSimulacion: una trampa del plan y, si se dice, su puerto interno (del manifiesto).
type ObjetivoSimulacion struct {
	Trampa  string `json:"trampa"`
	Interno int    `json:"interno,omitempty"`
}

// AlcanceSimulacion: el alcance autorizado de un ejercicio de fase 4 (docs/diseno/
// simulacion-adversarios.md). Rangos y Puertos son lo aprobado (van al cortafuegos del
// simulador y validan los destinos); Destinos son los «IPv4:puerto» concretos que se atacan,
// todos dentro de Rangos y Puertos; Cuentas son cuentas de prueba (nunca reales).
type AlcanceSimulacion struct {
	Rangos   []string           `json:"rangos"`
	Puertos  []int              `json:"puertos"`
	Destinos []string           `json:"destinos"`
	Cuentas  []CuentaSimulacion `json:"cuentas,omitempty"`
}

// CuentaSimulacion: una cuenta de prueba. ClaveCifrada solo la llevan las formas que la
// necesitan: la consola la cifra para este sensor (simulacion.DescifrarClave) y nunca viaja ni
// se guarda en claro en el plan.
// ReleSimulacion: el relé de la baliza (forma baliza-c2). La consola pone el nombre del relé
// del nodo y lo resuelve a IPv4 (las mismas que abre el cortafuegos del simulador).
type ReleSimulacion struct {
	Host string   `json:"host"`
	IPs  []string `json:"ips"`
}

type CuentaSimulacion struct {
	Usuario      string `json:"usuario"`
	Dominio      string `json:"dominio"`
	ClaveCifrada string `json:"claveCifrada,omitempty"`
}

// Prueba es lo que el sensor recibe de un módulo «prueba» (paquetes/contrato,
// prueba.schema.json): solo datos. La forma es una de la lista cerrada que implementa la
// imagen sd-simulador; ningún comando sale del módulo. Su huella va en el catálogo firmado.
type Prueba struct {
	ID         string           `json:"id"`
	Tipo       string           `json:"tipo"`
	Version    int              `json:"version"`
	Tecnica    string           `json:"tecnica"`
	Objetivo   string           `json:"objetivo"`
	Forma      string           `json:"forma"`
	Parametros ParametrosPrueba `json:"parametros"`
}

// ParametrosPrueba: los de todas las formas; cada forma usa los suyos (acotados en el
// esquema y otra vez en sd-motor y en la imagen).
type ParametrosPrueba struct {
	Intentos int    `json:"intentos,omitempty"`
	PausaMs  int    `json:"pausaMs,omitempty"`
	Ruta     string `json:"ruta,omitempty"`
	Metodo   string `json:"metodo,omitempty"`
	// Fase 4: el dominio del directorio (LDAP, Kerberos, túnel DNS) y, para kerberoasting, los SPN.
	Dominio string   `json:"dominio,omitempty"`
	Spns    []string `json:"spns,omitempty"`
	// Fase 4, baliza (baliza-c2): el jitter (por ciento) y cuántos latidos.
	JitterPct int `json:"jitterPct,omitempty"`
	Latidos   int `json:"latidos,omitempty"`
}
