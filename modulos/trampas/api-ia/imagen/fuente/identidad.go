// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// identidad: lo que hace que cada trampa parezca un servidor de IA distinto y
// coherente consigo mismo. Qué modelos tiene instalados, con qué digests,
// tamaños y fechas, y qué equipo finge ser (CPU o GPU), sale de una semilla
// propia de la trampa: se mantiene entre reinicios, es distinto en cada
// cliente y la imagen es la misma para todos (la semilla se lee al arrancar,
// no se compila). Nada sale del reloj ni es común a toda la flota.
//
// Encima de los modelos de serie, la trampa recuerda en memoria (con tope y
// sin guardar nada en disco) los que «descargan», crean o copian los
// visitantes y los de serie que borran: así el cliente de Ollama ve un
// servidor coherente (`ollama pull x` y luego `ollama run x` funciona).
type identidad struct {
	version  string
	semilla  string
	base     []modeloInstal // los modelos de serie
	gpu      bool
	vramGB   int
	arranque time.Time

	mu      sync.Mutex
	extra   []modeloInstal       // de los visitantes, el más antiguo primero
	ocultos map[string]time.Time // de serie borrados por un visitante: hasta cuándo
	cargado modeloInstal         // el último usado: el que /api/ps dice tener en memoria
	hasta   time.Time            // hasta cuándo sigue en memoria (keep_alive)
}

const (
	// maxExtra: modelos de los visitantes que se recuerdan; al pasar, se
	// olvida el más antiguo. Solo nombres y metadatos: unos pocos KB.
	maxExtra = 16
	// vidaOculto: lo que tarda en «volver» un modelo de serie borrado (para
	// que un visitante no deje la trampa vacía para los demás para siempre).
	vidaOculto = 30 * time.Minute
)

// modeloInstal: un modelo instalado, con lo que necesitan /api/tags, /api/ps
// y /api/show.
type modeloInstal struct {
	Nombre     string // "llama3.1:8b" o "qwen2.5:latest"
	Digest     string // sha256 de 64 hex
	TamBytes   int64
	Modificado time.Time
	Familia    string
	Parametros string
	Cuant      string
	Licencia   string
	Embedding  int
}

// generador: un *rand.Rand determinista a partir de la semilla y un dominio,
// para que cada faceta de la identidad sea estable e independiente.
func generador(dominio, semilla string, extra ...string) *rand.Rand {
	h := sha256.New()
	h.Write([]byte(dominio))
	h.Write([]byte{0})
	h.Write([]byte(semilla))
	for _, e := range extra {
		h.Write([]byte{0})
		h.Write([]byte(e))
	}
	s := h.Sum(nil)
	var a, b uint64
	for i := 0; i < 8; i++ {
		a |= uint64(s[i]) << (8 * i)
		b |= uint64(s[8+i]) << (8 * i)
	}
	return rand.New(rand.NewPCG(a, b))
}

func entre(r *rand.Rand, a, b int) int { return a + r.IntN(b-a+1) }

// vrams: memoria de vídeo, en GB, de las GPU que puede fingir la máquina; la
// usa /api/ps para decir cuánto del modelo cabe en la GPU.
var vrams = []int{8, 12, 16, 24, 24, 48}

// nuevaIdentidad deriva la identidad de la semilla y la configuración.
func nuevaIdentidad(c conf, semilla string, arranque time.Time) *identidad {
	id := &identidad{version: c.version, semilla: semilla, arranque: arranque, ocultos: map[string]time.Time{}}

	r := generador("sugardaddy-ia", semilla, c.catalogo)

	// GPU o CPU. El catálogo "grande" siempre con GPU; el resto, a veces.
	id.gpu = c.catalogo == "grande" || r.IntN(3) != 0
	if id.gpu {
		id.vramGB = vrams[r.IntN(len(vrams))]
		if c.catalogo == "grande" && id.vramGB < 24 {
			id.vramGB = 48
		}
	}

	// Qué modelos de su perfil están instalados: un subconjunto estable, sin
	// los que la versión fingida de Ollama aún no soportaba.
	var bases []string
	for _, b := range catalogos[c.catalogo] {
		if mc, ok := buscarModeloCat(b); ok && !versionMenor(c.version, mc.desde) {
			bases = append(bases, b)
		}
	}
	r.Shuffle(len(bases), func(i, j int) { bases[i], bases[j] = bases[j], bases[i] })
	if len(bases) > 2 {
		bases = bases[:entre(r, 3, min(len(bases), 7))]
	}

	for _, base := range bases {
		mc, _ := buscarModeloCat(base)
		// Una o dos etiquetas de cada modelo (":latest" es la primera variante).
		ets := []string{"latest"}
		for _, v := range mc.variantes {
			ets = append(ets, v.etiqueta)
		}
		r.Shuffle(len(ets), func(i, j int) { ets[i], ets[j] = ets[j], ets[i] })
		cuantas := 1
		if len(ets) > 1 && r.IntN(2) == 0 {
			cuantas = 2
		}
		for _, et := range ets[:cuantas] {
			id.base = append(id.base, id.modeloDe(mc, et, arranque.Add(-time.Duration(entre(r, 2*24, 240*24))*time.Hour)))
		}
	}
	sort.Slice(id.base, func(i, j int) bool { return id.base[i].Modificado.After(id.base[j].Modificado) })
	return id
}

// modeloDe arma un modelo instalado de una variante del catálogo. ":latest"
// y su variante comparten digest, como en Ollama.
func (id *identidad) modeloDe(mc modeloCat, etiqueta string, modificado time.Time) modeloInstal {
	v := mc.varianteDe(etiqueta)
	dig := sha256.Sum256([]byte("sugardaddy:" + id.semilla + ":" + mc.base + ":" + v.etiqueta))
	rm := generador("sugardaddy-ia-modelo", id.semilla, mc.base, v.etiqueta)
	return modeloInstal{
		Nombre:     mc.base + ":" + etiqueta,
		Digest:     hex.EncodeToString(dig[:]),
		TamBytes:   int64(v.gb*1e9) + int64(rm.IntN(50_000_000)),
		Modificado: modificado,
		Familia:    mc.familia,
		Parametros: v.parametros,
		Cuant:      mc.cuant,
		Licencia:   mc.licencia,
		Embedding:  mc.embedding,
	}
}

// nombreValido: la forma de un nombre de modelo de Ollama
// ([registro[:puerto]/][espacio/]modelo[:etiqueta]), sin recorridos.
var nombreValido = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9.-]{0,79}(?::[0-9]{1,5})?/)?(?:[A-Za-z0-9][A-Za-z0-9._-]{0,79}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,79}(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,79})?$`)

func esNombreValido(n string) bool {
	return len(n) <= 256 && nombreValido.MatchString(n) && !strings.Contains(n, "..")
}

// canonico: como Ollama, "llama3.1" es "llama3.1:latest" y
// "registry.ollama.ai/library/llama3.1" es el mismo, sin distinguir mayúsculas.
func canonico(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	n = strings.TrimPrefix(n, "registry.ollama.ai/")
	n = strings.TrimPrefix(n, "library/")
	if i := strings.LastIndexByte(n, '/'); !strings.Contains(n[i+1:], ":") {
		n += ":latest"
	}
	return n
}

// registroAjeno dice si un nombre apunta a un registro que no es el de
// Ollama ("otro.host/x/y" o "host:5000/x"): es la vía de CVE-2024-37032 (el
// registro del atacante sirve un manifiesto con recorrido de rutas).
func registroAjeno(n string) (string, bool) {
	i := strings.IndexByte(n, '/')
	if i <= 0 {
		return "", false
	}
	host := strings.ToLower(n[:i])
	if !strings.ContainsAny(host, ".:") && host != "localhost" {
		return "", false // es un espacio de nombres ("usuario/modelo")
	}
	if host == "registry.ollama.ai" || host == "ollama.com" {
		return "", false
	}
	return host, true
}

// lista: los modelos instalados ahora, del más reciente al más antiguo (como
// /api/tags de Ollama).
func (id *identidad) lista(ahora time.Time) []modeloInstal {
	id.mu.Lock()
	defer id.mu.Unlock()
	out := make([]modeloInstal, 0, len(id.base)+len(id.extra))
	for _, m := range id.base {
		if !id.ocultoLocked(m.Nombre, ahora) {
			out = append(out, m)
		}
	}
	out = append(out, id.extra...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Modificado.After(out[j].Modificado) })
	return out
}

func (id *identidad) ocultoLocked(nombre string, ahora time.Time) bool {
	hasta, ok := id.ocultos[nombre]
	if ok && ahora.After(hasta) {
		delete(id.ocultos, nombre)
		return false
	}
	return ok
}

// resuelve devuelve el modelo instalado que corresponde a lo que pide el
// cliente (con las equivalencias de nombre de Ollama).
func (id *identidad) resuelve(pedido string, ahora time.Time) (modeloInstal, bool) {
	if pedido == "" || len(pedido) > 512 {
		return modeloInstal{}, false
	}
	c := canonico(pedido)
	for _, m := range id.lista(ahora) {
		if canonico(m.Nombre) == c {
			return m, true
		}
	}
	return modeloInstal{}, false
}

// anadir apunta un modelo que un visitante acaba de «descargar», crear o
// copiar (desde: el modelo del que sale, si se sabe). Solo nombres válidos;
// devuelve el modelo como queda.
func (id *identidad) anadir(nombre string, desde *modeloInstal, ahora time.Time) (modeloInstal, bool) {
	if !esNombreValido(nombre) {
		return modeloInstal{}, false
	}
	c := canonico(nombre)
	id.mu.Lock()
	defer id.mu.Unlock()
	for _, m := range id.base {
		if canonico(m.Nombre) == c {
			delete(id.ocultos, m.Nombre) // vuelve a estar
			return m, true
		}
	}
	for i := range id.extra {
		if canonico(id.extra[i].Nombre) == c {
			id.extra[i].Modificado = ahora
			return id.extra[i], true
		}
	}
	// El nombre se enseña como lo guarda Ollama: sin el registro por defecto y
	// con su etiqueta.
	mostrar := strings.TrimPrefix(c, "library/")
	var m modeloInstal
	switch {
	case desde != nil:
		m = *desde
		m.Nombre = mostrar
		if mostrar != canonico(desde.Nombre) {
			d := sha256.Sum256([]byte("sugardaddy:" + id.semilla + ":copia:" + mostrar))
			m.Digest = hex.EncodeToString(d[:])
		}
	default:
		m = id.modeloPorNombre(mostrar)
	}
	m.Modificado = ahora
	if len(id.extra) >= maxExtra {
		id.extra = append(id.extra[:0], id.extra[1:]...)
	}
	id.extra = append(id.extra, m)
	return m, true
}

// modeloPorNombre arma un modelo para un nombre cualquiera: si su base está en
// el catálogo, con sus datos; si no, genérico y coherente con su etiqueta.
func (id *identidad) modeloPorNombre(nombre string) modeloInstal {
	base, etiqueta := partirNombre(nombre)
	corto := base
	if i := strings.LastIndexByte(corto, '/'); i >= 0 {
		corto = corto[i+1:]
	}
	if mc, ok := buscarModeloCat(corto); ok {
		m := id.modeloDe(mc, etiqueta, id.arranque)
		m.Nombre = nombre
		return m
	}
	generico := modeloCat{base: base, familia: "llama", cuant: "Q4_K_M", licencia: licApache, embedding: 4096,
		variantes: []variante{{"latest", "7.2B", 4.1}}}
	m := id.modeloDe(generico, etiqueta, id.arranque)
	m.Nombre = nombre
	return m
}

// quitar borra un modelo: los de los visitantes se olvidan; los de serie se
// ocultan un rato. Dice si estaba instalado.
func (id *identidad) quitar(nombre string, ahora time.Time) bool {
	c := canonico(nombre)
	id.mu.Lock()
	defer id.mu.Unlock()
	for i := range id.extra {
		if canonico(id.extra[i].Nombre) == c {
			id.extra = append(id.extra[:i], id.extra[i+1:]...)
			return true
		}
	}
	for _, m := range id.base {
		if canonico(m.Nombre) == c && !id.ocultoLocked(m.Nombre, ahora) {
			id.ocultos[m.Nombre] = ahora.Add(vidaOculto)
			return true
		}
	}
	return false
}

func partirNombre(n string) (base, etiqueta string) {
	i := strings.LastIndexByte(n, '/')
	if j := strings.LastIndexByte(n, ':'); j > i {
		return n[:j], n[j+1:]
	}
	return n, "latest"
}

// numParametros pasa "8.0B" o "137M" a un número de parámetros creíble (con
// unas cifras de más, como los que lee Ollama del GGUF).
func numParametros(p, semilla string) int64 {
	if p == "" {
		return 0
	}
	mult := 1e9
	switch p[len(p)-1] {
	case 'M':
		mult = 1e6
	case 'K':
		mult = 1e3
	}
	f, err := strconv.ParseFloat(p[:len(p)-1], 64)
	if err != nil {
		return 0
	}
	r := generador("sugardaddy-ia-param", semilla, p)
	return int64(f*mult) + int64(r.IntN(int(mult/20)+1))
}

// keepAlive: lo que Ollama deja un modelo en memoria tras usarlo.
const keepAlive = 5 * time.Minute

// usar apunta que un modelo se acaba de usar: queda «en memoria» un rato.
func (id *identidad) usar(m modeloInstal, ahora time.Time) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.cargado, id.hasta = m, ahora.Add(keepAlive)
}

// enMemoria: el modelo cargado ahora, si lo hay.
func (id *identidad) enMemoria(ahora time.Time) (modeloInstal, time.Time, bool) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.cargado.Nombre == "" || ahora.After(id.hasta) {
		return modeloInstal{}, time.Time{}, false
	}
	return id.cargado, id.hasta, true
}

// digestCorto: los primeros 12 hex del digest, como enseña Ollama.
func digestCorto(dig string) string {
	if len(dig) >= 12 {
		return dig[:12]
	}
	return dig
}
