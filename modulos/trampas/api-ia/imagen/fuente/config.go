// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// conf es la configuración de la trampa, leída de SD_IA_*. Los topes los fija
// el manifiesto, no el cliente: acotan memoria, CPU y disco aunque miles de
// atacantes escriban a la vez.
type conf struct {
	escucha  string // SD_IA_LISTEN, por defecto :11434
	registro string // SD_IA_LOG, por defecto /registros/ia.json
	version  string // SD_IA_VERSION: la versión de Ollama que anuncia
	catalogo string // SD_IA_CATALOGO: general, codigo o grande
	// clave (SD_IA_CLAVE): vacía, la API va abierta como un Ollama recién
	// instalado (acepta cualquier clave o ninguna). Con valor, finge estar
	// detrás de un proxy con clave: sin ella contesta 401, y quien la use
	// sabe de dónde la sacó.
	clave string
	// semilla de la identidad de esta trampa (SD_IA_SEMILLA). Vacía: la que
	// se guarda junto al registro, creada al azar la primera vez.
	semilla string
	// primeraInstalacion (SD_IA_PRIMERA_INSTALACION=si): la fachada de un
	// Open WebUI recién instalado, sin reclamar para cada IP (alta.go).
	primeraInstalacion bool

	maxConex   int   // SD_IA_MAX_CONN: conexiones a la vez en total
	maxConexIP int   // SD_IA_MAX_CONN_IP: conexiones a la vez de una misma IP
	maxCuerpo  int64 // SD_IA_MAX_BODY_KB: bytes de un cuerpo JSON
	maxCuerpos int   // SD_IA_MAX_CUERPOS: cuerpos que se leen y decodifican a la vez
	maxBlob    int64 // SD_IA_MAX_BLOB_MB: bytes de una subida que se leen (se cuentan y se resumen; no se guardan)
	maxLogDia  int64 // SD_IA_MAX_LOG_BYTES: tope de bytes por día del registro (0 = sin tope)
	resumen    time.Duration
	// pausa entre trozos de una respuesta en streaming: como un modelo que
	// genera en CPU. También retiene un poco al que automatiza.
	pausa time.Duration
}

// versiones de Ollama que puede fingir. Cualquier otra se queda en la primera.
var versiones = []string{"0.12.3", "0.11.4", "0.9.6"}

func cargarConf() conf {
	c := conf{
		escucha:    env("SD_IA_LISTEN", ":11434"),
		registro:   env("SD_IA_LOG", "/registros/ia.json"),
		version:    env("SD_IA_VERSION", versiones[0]),
		catalogo:   env("SD_IA_CATALOGO", "general"),
		clave:      os.Getenv("SD_IA_CLAVE"),
		semilla:    os.Getenv("SD_IA_SEMILLA"),
		maxConex:   envN("SD_IA_MAX_CONN", 256),
		maxConexIP: envN("SD_IA_MAX_CONN_IP", 16),
		maxCuerpo:  int64(envN("SD_IA_MAX_BODY_KB", 256)) << 10,
		maxCuerpos: envN("SD_IA_MAX_CUERPOS", 16),
		maxBlob:    int64(envN("SD_IA_MAX_BLOB_MB", 64)) << 20,
		maxLogDia:  int64(envN("SD_IA_MAX_LOG_BYTES", 64<<20)),
		resumen:    time.Duration(envN("SD_IA_RESUMEN_S", 300)) * time.Second,
		pausa:      time.Duration(envN("SD_IA_PAUSA_MS", 60)) * time.Millisecond,
	}
	// Apagado salvo «si» exacto.
	c.primeraInstalacion = os.Getenv("SD_IA_PRIMERA_INSTALACION") == "si"
	return c.conMinimos()
}

// conMinimos corrige valores absurdos (0, negativos, desconocidos) para que
// un error de configuración no deje la trampa sin servicio ni sin topes.
func (c conf) conMinimos() conf {
	ok := false
	for _, v := range versiones {
		ok = ok || v == c.version
	}
	if !ok {
		c.version = versiones[0]
	}
	if _, existe := catalogos[c.catalogo]; !existe {
		c.catalogo = "general"
	}
	if len(c.clave) > 256 {
		c.clave = c.clave[:256]
	}
	if c.maxConex <= 0 {
		c.maxConex = 256
	}
	if c.maxConexIP <= 0 {
		c.maxConexIP = 16
	}
	// Cuerpos a la vez × tamaño de cada uno acota la memoria de las
	// peticiones: con los valores por defecto, unos 4 MB leídos (y unas pocas
	// veces eso al decodificar), holgado en 64 MB.
	if c.maxCuerpo <= 0 || c.maxCuerpo > 2<<20 {
		c.maxCuerpo = 256 << 10
	}
	if techo := max(1, int(int64(16<<20)/c.maxCuerpo)); c.maxCuerpos <= 0 || c.maxCuerpos > techo {
		c.maxCuerpos = min(16, techo)
	}
	if c.maxBlob <= 0 || c.maxBlob > 1<<30 {
		c.maxBlob = 64 << 20
	}
	if c.maxLogDia < 0 {
		c.maxLogDia = 0
	}
	if c.resumen <= 0 {
		c.resumen = 5 * time.Minute
	}
	if c.pausa < 0 || c.pausa > time.Second {
		c.pausa = 60 * time.Millisecond
	}
	return c
}

// nombreSemilla: el fichero, junto al registro, donde se guarda la semilla.
const nombreSemilla = ".semilla-ia"

// cargarSemilla devuelve la semilla de la identidad: la de la configuración,
// la guardada junto al registro o una nueva al azar (que se guarda).
func cargarSemilla(c conf) string {
	if c.semilla != "" {
		return c.semilla
	}
	ruta := filepath.Join(filepath.Dir(c.registro), nombreSemilla)
	if b, err := os.ReadFile(ruta); err == nil {
		if s := strings.TrimSpace(string(b)); len(s) >= 16 && len(s) <= 128 {
			return s
		}
	}
	s := aleatorioHex(16)
	if err := os.WriteFile(ruta, []byte(s+"\n"), 0o600); err != nil {
		if h, err := os.Hostname(); err == nil && h != "" {
			return "equipo:" + h
		}
	}
	return s
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envN(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
