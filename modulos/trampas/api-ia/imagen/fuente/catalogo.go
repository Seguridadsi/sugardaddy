// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strconv"
	"strings"
)

// Catálogo de modelos que la trampa puede fingir tener instalados. Son nombres
// reales y públicos de modelos abiertos (los que cualquiera descarga con
// `ollama pull`): no imitan a un producto de pago ni a una organización, y no
// hay ningún peso detrás. Cada perfil es una mezcla creíble para un equipo
// distinto; cuál y cuántos modelos salen de la semilla (ver identidad.go).

// variante: una etiqueta de un modelo (su tamaño), con los parámetros que
// enseña Ollama y lo que ocupa en disco, aproximado, en GB.
type variante struct {
	etiqueta   string
	parametros string
	gb         float64
}

// modeloCat describe un modelo del catálogo. La primera variante es la que
// Ollama sirve como ":latest" (mismo digest).
type modeloCat struct {
	base      string
	familia   string
	cuant     string
	licencia  string // título de la licencia, lo que enseña /api/show
	desde     string // primera versión de Ollama que lo soporta
	embedding int    // dimensiones del vector de embeddings
	variantes []variante
}

const (
	licLlama   = "LLAMA COMMUNITY LICENSE AGREEMENT"
	licApache  = "Apache License\nVersion 2.0, January 2004"
	licMIT     = "MIT License"
	licGemma   = "Gemma Terms of Use"
	licDeep    = "DEEPSEEK LICENSE AGREEMENT"
	licDeepMIT = "MIT License\n\nCopyright (c) 2023 DeepSeek"
)

var todosModelos = []modeloCat{
	{"llama3.2", "llama", "Q4_K_M", licLlama, "0.3.12", 3072, []variante{{"3b", "3.2B", 2.0}, {"1b", "1.2B", 1.3}}},
	{"llama3.1", "llama", "Q4_K_M", licLlama, "0.3.0", 4096, []variante{{"8b", "8.0B", 4.9}, {"70b", "70.6B", 43}}},
	{"llama3.3", "llama", "Q4_K_M", licLlama, "0.5.0", 8192, []variante{{"70b", "70.6B", 43}}},
	{"qwen2.5", "qwen2", "Q4_K_M", licApache, "0.3.10", 3584, []variante{{"7b", "7.6B", 4.7}, {"14b", "14.8B", 9.0}, {"3b", "3.1B", 1.9}}},
	{"qwen2.5-coder", "qwen2", "Q4_K_M", licApache, "0.3.10", 3584, []variante{{"7b", "7.6B", 4.7}, {"14b", "14.8B", 9.0}, {"1.5b", "1.5B", 0.99}}},
	{"qwen3", "qwen3", "Q4_K_M", licApache, "0.6.6", 4096, []variante{{"8b", "8.2B", 5.2}, {"4b", "4.0B", 2.5}, {"14b", "14.8B", 9.3}}},
	{"mistral", "llama", "Q4_K_M", licApache, "0.3.0", 4096, []variante{{"7b", "7.2B", 4.1}}},
	{"gemma2", "gemma2", "Q4_0", licGemma, "0.3.0", 3584, []variante{{"9b", "9.2B", 5.4}, {"2b", "2.6B", 1.6}}},
	{"gemma3", "gemma3", "Q4_K_M", licGemma, "0.6.0", 2560, []variante{{"4b", "4.3B", 3.3}, {"12b", "12.2B", 8.1}, {"27b", "27.4B", 17}}},
	{"phi3", "phi3", "Q4_0", licMIT, "0.3.0", 3072, []variante{{"mini", "3.8B", 2.2}, {"medium", "14.0B", 7.9}}},
	{"codellama", "llama", "Q4_0", licLlama, "0.3.0", 4096, []variante{{"7b", "7B", 3.8}, {"13b", "13B", 7.4}}},
	{"deepseek-coder-v2", "deepseek2", "Q4_0", licDeep, "0.3.0", 2048, []variante{{"16b", "15.7B", 8.9}}},
	{"deepseek-r1", "qwen2", "Q4_K_M", licDeepMIT, "0.5.7", 3584, []variante{{"7b", "7.6B", 4.7}, {"8b", "8.2B", 5.2}, {"14b", "14.8B", 9.0}, {"32b", "32.8B", 20}}},
	{"gpt-oss", "gptoss", "MXFP4", licApache, "0.11.0", 2880, []variante{{"20b", "20.9B", 14}, {"120b", "116.8B", 65}}},
	{"nomic-embed-text", "nomic-bert", "F16", licApache, "0.3.0", 768, []variante{{"v1.5", "137M", 0.274}}},
	{"mxbai-embed-large", "bert", "F16", licApache, "0.3.0", 1024, []variante{{"335m", "334M", 0.67}}},
	{"llava", "llama", "Q4_0", licApache, "0.3.0", 4096, []variante{{"7b", "7B", 4.7}, {"13b", "13B", 8.0}}},
}

// catalogos: qué modelos base entran en cada perfil de catálogo. La trampa
// instala un subconjunto, elegido por la semilla, de la lista de su perfil.
var catalogos = map[string][]string{
	// Un equipo que prueba IA en general: varios modelos de chat y uno de
	// embeddings para algún RAG.
	"general": {"llama3.2", "llama3.1", "qwen2.5", "qwen3", "mistral", "gemma2", "gemma3", "phi3", "deepseek-r1", "nomic-embed-text"},
	// Un equipo de desarrollo: modelos de código.
	"codigo": {"qwen2.5-coder", "codellama", "deepseek-coder-v2", "deepseek-r1", "qwen3", "llama3.1", "gpt-oss", "nomic-embed-text"},
	// Una máquina con GPU grande: modelos grandes y multimodales.
	"grande": {"llama3.1", "llama3.3", "qwen2.5", "qwen3", "gemma3", "deepseek-coder-v2", "deepseek-r1", "gpt-oss", "llava", "mxbai-embed-large"},
}

// buscarModeloCat devuelve el modeloCat cuyo nombre base coincide.
func buscarModeloCat(base string) (modeloCat, bool) {
	for _, m := range todosModelos {
		if m.base == base {
			return m, true
		}
	}
	return modeloCat{}, false
}

// varianteDe devuelve la variante de una etiqueta ("latest" es la primera).
// Una etiqueta que el catálogo no conoce y parece un tamaño ("32b") se
// estima; si no, se toma la primera con esa etiqueta.
func (m modeloCat) varianteDe(etiqueta string) variante {
	if etiqueta == "" || etiqueta == "latest" {
		return m.variantes[0]
	}
	for _, v := range m.variantes {
		if v.etiqueta == etiqueta {
			return v
		}
	}
	if v, ok := varianteEstimada(etiqueta); ok {
		return v
	}
	v := m.variantes[0]
	v.etiqueta = etiqueta
	return v
}

// varianteEstimada saca parámetros y tamaño de una etiqueta con forma de
// tamaño ("7b", "1.5b", "70b-instruct-q4_K_M"): unos 0,6 GB por cada mil
// millones de parámetros en Q4.
func varianteEstimada(etiqueta string) (variante, bool) {
	t := strings.ToLower(etiqueta)
	if i := strings.IndexByte(t, '-'); i > 0 {
		t = t[:i]
	}
	if !strings.HasSuffix(t, "b") {
		return variante{}, false
	}
	n, err := strconv.ParseFloat(strings.TrimSuffix(t, "b"), 64)
	if err != nil || n <= 0 || n > 1000 {
		return variante{}, false
	}
	return variante{etiqueta, strconv.FormatFloat(n, 'f', -1, 64) + "B", n * 0.6}, true
}

// versionMenor dice si la versión a es anterior a b ("0.9.6" < "0.11.0").
func versionMenor(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
