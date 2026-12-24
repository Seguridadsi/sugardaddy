// SPDX-License-Identifier: AGPL-3.0-only

// Package consola es el lado del sensor de la API de la consola. Toda
// conexión la abre el sensor.
package consola

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/confianza"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
	"github.com/kinomakino/sugardaddy/sensor/internal/relevo"
)

// Topes de lo que se lee de una respuesta de la consola (auditoría 2026-11-14,
// §5 h08): una consola tomada o rota no puede llenar la memoria del sensor. El
// plan lleva los manifiestos de todas sus trampas; lo demás es pequeño.
const (
	topePlan      = 64 << 20
	topeRespuesta = 4 << 20
	// Cuántas trampas y toques admite un plan: lo que pase de aquí no es de un nodo (el catálogo
	// entero son unas 150; con varias copias de cada una, unas cuantas más). Sin tope, una consola
	// tomada repetiría un manifiesto del catálogo firmado con miles de ids y llenaría la máquina de
	// contenedores. Se rechaza el plan entero: truncarlo haría retirar las trampas que quedaran fuera.
	TopeTrampasPlan = 1000
	TopeToquesPlan  = 1000
)

// leerConTope lee el cuerpo entero si no pasa del tope; si pasa, error.
func leerConTope(r io.Reader, tope int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, tope+1))
	if err == nil && int64(len(b)) > tope {
		return nil, fmt.Errorf("the console answer is larger than %d bytes", tope)
	}
	return b, err
}

type Cliente struct {
	Base  string
	Token string
	http  *http.Client
	// Registro: este sensor tiene credencial del registro privado. Se dice al
	// pedir el plan; si no, la consola le da la imagen pública de cada trampa.
	Registro bool
	// Version del sensor, que se dice al pedir el plan: la consola no le manda
	// trampas que piden un sensor más nuevo.
	Version string
	// El último plan recibido y su huella (ETag), para no volver a bajarlo si
	// la consola dice que no ha cambiado.
	planMu     sync.Mutex
	planEtag   string
	planCuerpo []byte
	// Lo que la consola dijo de versiones en su última respuesta del plan.
	compat Compatibilidad
}

func Nuevo(base, token string) *Cliente {
	return NuevoCon(base, token, &http.Client{Timeout: 30 * time.Second, CheckRedirect: confianza.SoloMismoSitio})
}

// NuevoCon usa un cliente HTTP ya armado (p. ej., con la CA de la consola).
func NuevoCon(base, token string, h *http.Client) *Cliente {
	return &Cliente{Base: base, Token: token, http: h}
}

func (c *Cliente) peticion(ctx context.Context, metodo, ruta, tipo string, cuerpo []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, metodo, c.Base+ruta, bytes.NewReader(cuerpo))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if tipo != "" {
		req.Header.Set("Content-Type", tipo)
	}
	return c.http.Do(req)
}

func (c *Cliente) Plan(ctx context.Context) (plan.Plan, error) {
	var p plan.Plan
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/api/sensor/plan", nil)
	if err != nil {
		return p, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if c.Registro {
		req.Header.Set("Sugardaddy-Registro", "si")
	}
	if c.Version != "" {
		req.Header.Set("Sugardaddy-Version", c.Version)
	}
	// El plan que ya se tiene: si la consola contesta que es el mismo (304), no
	// lo vuelve a mandar. Una consola anterior ignora la cabecera y lo manda.
	c.planMu.Lock()
	etag, guardado := c.planEtag, c.planCuerpo
	c.planMu.Unlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return p, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotModified {
		c.anotarCompatibilidad(resp.Header)
	}
	cuerpo := guardado
	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		// El mismo de antes: se lee de lo guardado.
	case resp.StatusCode == http.StatusOK:
		if cuerpo, err = leerConTope(resp.Body, topePlan); err != nil {
			return p, err
		}
		c.planMu.Lock()
		c.planEtag, c.planCuerpo = resp.Header.Get("ETag"), cuerpo
		if c.planEtag == "" {
			c.planCuerpo = nil
		}
		c.planMu.Unlock()
	default:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return p, fmt.Errorf("plan: %d %s", resp.StatusCode, b)
	}
	// Los topes, ANTES de decodificar: un cuerpo de 64 MiB de «{},{},…» son 20 millones de
	// trampas vacías, y decodificarlas enteras para luego contarlas llena la memoria.
	if err := contarPlan(cuerpo); err != nil {
		return plan.Plan{}, err
	}
	err = json.Unmarshal(cuerpo, &p)
	if p.Trampas == nil {
		p.Trampas = p.Senuelos
	}
	if err == nil && (len(p.Trampas) > TopeTrampasPlan || len(p.Toques) > TopeToquesPlan) {
		return plan.Plan{}, fmt.Errorf("plan: %d decoys and %d probes are more than a node can have (limits %d and %d): it is not applied", len(p.Trampas), len(p.Toques), TopeTrampasPlan, TopeToquesPlan)
	}
	return p, err
}

// Informar dice a la consola cómo han quedado las trampas y, desde la
// 0.13.1, cómo es su motor de contenedores y lo que se sabe de la máquina
// (hechos con espacio de nombres, como red.ipOrigenReal). Una consola
// anterior solo lee las trampas.
func (c *Cliente) Informar(ctx context.Context, estados, motor any, hechos map[string]any) error {
	b, _ := json.Marshal(map[string]any{"trampas": estados, "motor": motor, "hechos": hechos})
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/estado", "application/json", b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("state: %d", resp.StatusCode)
	}
	return nil
}

// ErrSinSalud: la consola es anterior a la pestaña «Health» y no sabe
// recibir la salud del sensor (docs/diseno/salud.md).
var ErrSinSalud = errors.New("the console does not take health samples")

// InformarSalud manda a la consola la muestra de salud de la máquina y las
// trampas del sensor.
func (c *Cliente) InformarSalud(ctx context.Context, muestra any) error {
	b, _ := json.Marshal(muestra)
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/salud", "application/json", b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ErrSinSalud
	}
	return fmt.Errorf("health: %d", resp.StatusCode)
}

// ErrDemasiadoGrande: la consola no admite una entrega de ese tamaño. Se
// reintenta con menos líneas, nunca con las mismas.
var ErrDemasiadoGrande = errors.New("delivery too large for the console")

// ErrFalloConsola: la consola ha atendido la entrega y ha fallado al
// procesarla (un 500, o un 5xx que no es de «no estoy»). Puede ser una línea
// que no sabe guardar y que fallaría siempre (C01 de la auditoría de
// 2026-11-14): el sensor parte el lote para aislarla (atasco.go en cmd/sensor).
// 502, 503 y 504 los da un proxy o una consola que arranca: no son de la línea.
var ErrFalloConsola = errors.New("the console failed to process the delivery")

func falloAlProcesar(codigo int) bool {
	switch codigo {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return false
	}
	return codigo >= 500 && codigo <= 599
}

type Recepcion struct {
	OK         bool   `json:"ok"`
	Aceptadas  int    `json:"aceptadas"`
	UltimoHash string `json:"ultimoHash"`
	Linea      int    `json:"linea"`
	Motivo     string `json:"motivo"`
}

// Entregar manda líneas tal cual, en NDJSON. Devuelve cuántas aceptó la
// consola; si cortó la cadena, también por qué.
func (c *Cliente) Entregar(ctx context.Context, lineas [][]byte) (Recepcion, error) {
	var r Recepcion
	cuerpo := append(bytes.Join(lineas, []byte("\n")), '\n')
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/eventos", "application/x-ndjson", cuerpo)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		return r, ErrDemasiadoGrande
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if falloAlProcesar(resp.StatusCode) {
			return r, fmt.Errorf("%w: events: %d %s", ErrFalloConsola, resp.StatusCode, b)
		}
		return r, fmt.Errorf("events: %d %s", resp.StatusCode, b)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, topeRespuesta)).Decode(&r); err != nil {
		return r, err
	}
	// Las aceptadas son un índice del lote: una consola tomada o rota no puede
	// mandar una cifra fuera de [0, len(lineas)] y tumbar al sensor con un
	// slice fuera de rango, ni correr lo entregado más allá de la cola
	// (auditoría 2026-11-23 §4.11). Es una respuesta rota como cualquier otra:
	// error normal (se reintenta con pausa), no ErrFalloConsola, que partiría el
	// lote y podría acabar apartando líneas que no tienen la culpa.
	if r.Aceptadas < 0 || r.Aceptadas > len(lineas) {
		return Recepcion{}, fmt.Errorf("events: the console answered %d accepted lines for a delivery of %d", r.Aceptadas, len(lineas))
	}
	return r, nil
}

// ErrArtefactoRechazado: la consola no quiere esta copia y NO hay que
// reintentar — la captura está apagada (403), es demasiado grande (413) o el
// contenido no cuadra (400). El sensor la descarta.
var ErrArtefactoRechazado = errors.New("the console rejects the artifact copy")

// ErrEventoNoVisto: la consola aún no conoce el evento del artefacto (404).
// Es transitorio: el evento llega en una entrega posterior; se reintenta.
var ErrEventoNoVisto = errors.New("the console does not know the artifact event yet")

// SubirArtefacto sube la COPIA de un fichero que capturó una trampa (el binario
// que el atacante mandó traer o dejó). Los metadatos van en la query y el
// contenido en el cuerpo. Idempotente: la consola deduplica por sha256. Ver
// docs/diseno/captura-artefactos.md.
func (c *Cliente) SubirArtefacto(ctx context.Context, evento, tipo, sha256, nombre string, cuerpo []byte) error {
	q := url.Values{"evento": {evento}, "tipo": {tipo}, "sha256": {sha256}}
	if nombre != "" {
		q.Set("nombre", nombre)
	}
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/artefactos?"+q.Encode(), "application/octet-stream", cuerpo)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrEventoNoVisto
	case http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusBadRequest:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("%w: %d %s", ErrArtefactoRechazado, resp.StatusCode, b)
	default:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("artifacts: %d %s", resp.StatusCode, b)
	}
}

// Relevo pregunta a la consola si este sensor puede pasar ya su nodo a la
// configuración firmada. nil: todavía no.
func (c *Cliente) Relevo(ctx context.Context) (*relevo.Oferta, error) {
	resp, err := c.peticion(ctx, http.MethodGet, "/api/sensor/relevo", "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("handover: %d", resp.StatusCode)
	}
	var o *relevo.Oferta
	return o, json.NewDecoder(io.LimitReader(resp.Body, topeRespuesta)).Decode(&o)
}

// InformarToque dice a la consola cómo ha ido un toque de prueba.
func (c *Cliente) InformarToque(ctx context.Context, id string, ok bool, detalle string) error {
	b, _ := json.Marshal(map[string]any{"id": id, "ok": ok, "detalle": detalle})
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/toques", "application/json", b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("touch: %d", resp.StatusCode)
	}
	return nil
}

// InformarRegistroSimulacion manda a la consola las acciones exactas que ha apuntado el
// simulador de un ejercicio (líneas SDREG, docs/diseno/simulacion-registro.md).
func (c *Cliente) InformarRegistroSimulacion(ctx context.Context, ejercicio string, acciones []json.RawMessage) error {
	b, _ := json.Marshal(map[string]any{"ejercicio": ejercicio, "acciones": acciones})
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/simulacion/registro", "application/json", b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("simulation log: %d", resp.StatusCode)
	}
	return nil
}

// InformarRelevo dice a la consola cómo va el relevo (aplicando o fallida).
func (c *Cliente) InformarRelevo(ctx context.Context, estado, detalle string) error {
	b, _ := json.Marshal(map[string]string{"estado": estado, "detalle": detalle})
	resp, err := c.peticion(ctx, http.MethodPost, "/api/sensor/relevo", "application/json", b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// 409: la consola no da el cerrojo (otro relevo en curso, o ya no toca).
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("handover: %d", resp.StatusCode)
	}
	return nil
}

// contarPlan cuenta, sin decodificarlas, las trampas (y las «senuelos» de las consolas
// anteriores) y los toques de un plan, y falla en cuanto una lista pasa del tope. Los
// nombres de campo se comparan sin distinguir mayúsculas, como hace encoding/json: con
// «TRAMPAS» la lista se decodificaría igual. Un cuerpo que no es JSON se deja a Unmarshal,
// que dará su error.
func contarPlan(cuerpo []byte) error {
	dec := json.NewDecoder(bytes.NewReader(cuerpo))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil
		}
		nombre, _ := k.(string)
		tope := 0
		switch {
		case strings.EqualFold(nombre, "trampas"), strings.EqualFold(nombre, "senuelos"):
			tope = TopeTrampasPlan
		case strings.EqualFold(nombre, "toques"):
			tope = TopeToquesPlan
		}
		if tope == 0 {
			var salto json.RawMessage
			if dec.Decode(&salto) != nil {
				return nil
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			if err != nil {
				return nil
			}
			continue // null u otra cosa: Unmarshal decide
		}
		for n := 0; dec.More(); n++ {
			if n >= tope {
				return fmt.Errorf("plan: more than %d entries in %q: more than a node can have, it is not applied", tope, nombre)
			}
			var elemento json.RawMessage
			if dec.Decode(&elemento) != nil {
				return nil
			}
		}
		if _, err := dec.Token(); err != nil { // el ]
			return nil
		}
	}
	return nil
}
