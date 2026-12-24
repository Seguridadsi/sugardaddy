// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// La rotación de emergencia de las claves del panel: gemelo de
// paquetes/canal/src/emergencia-panel.ts (docs/administrador/claves/compromiso.md).
//
// El actualizador guarda su propia copia de las claves del panel (claves-panel.json, baja.go):
// con ella comprueba el aviso de baja sin fiarse de la consola. Si SeguridadSI rota las claves
// del panel por emergencia (panel tomado, clave filtrada, tenant comprometido), esa copia tiene
// que rotar también; si no, quien tenga la clave vieja podría seguir firmando avisos de baja.
// La orden la firma la raíz fuera de línea con su umbral, y se baja de la misma copia estática
// que la marca de tiempo (el repo público), que el panel no controla. Aquí no hay dirección del
// panel: la orden vale para estas claves si confían en alguna de la lista o de `reemplaza`
// (ClavesPanelTras), como en la consola. Una orden más vieja o igual que la aplicada no vale.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// FicheroEmergenciaPanel: la orden, en la copia estática.
	FicheroEmergenciaPanel = "emergencia-panel.json"
	maxVidaEmergenciaPanel = 90 * 24 * time.Hour
	maxTextoEmergencia     = 8192
)

type OrdenEmergenciaPanel struct {
	Tipo        string       `json:"tipo"`
	Version     int          `json:"version"`
	Antes       []string     `json:"antes"`
	ClavesPanel *ClavesPanel `json:"clavesPanel"`
	Direccion   string       `json:"direccion,omitempty"`
	Caduca      string       `json:"caduca"`
	Emitida     string       `json:"emitida"`
}

type EmergenciaPanelFirmada struct {
	Orden  string  `json:"orden"`
	Firmas []Firma `json:"firmas"`
}

// VerificarEmergenciaPanel: firmas de la raíz (umbral), forma y vigencia.
func VerificarEmergenciaPanel(raiz *RaizDeConfianza, f EmergenciaPanelFirmada, ahora time.Time) (OrdenEmergenciaPanel, error) {
	var o OrdenEmergenciaPanel
	if raiz == nil {
		return o, errors.New("this node has no signing root to check the order")
	}
	if f.Orden == "" || len(f.Orden) > maxTextoEmergencia || len(f.Firmas) == 0 || len(f.Firmas) > 16 {
		return o, errors.New("does not have the form of a signed emergency order")
	}
	if cuantasFirman(raiz.Claves, f.Orden, f.Firmas) < raiz.Umbral {
		return o, errors.New("the order is not signed by the SeguridadSI signing root")
	}
	if err := json.Unmarshal([]byte(f.Orden), &o); err != nil || o.Tipo != "emergencia-panel" || o.Version != 1 {
		return OrdenEmergenciaPanel{}, errors.New("not a Central emergency order")
	}
	if len(o.Antes) == 0 || len(o.Antes) > 8 {
		return OrdenEmergenciaPanel{}, errors.New("malformed Central names")
	}
	if err := motivoClavesPanel(o.ClavesPanel); err != nil {
		return OrdenEmergenciaPanel{}, err
	}
	emitida, ok1 := fechaAviso(o.Emitida)
	caduca, ok2 := fechaAviso(o.Caduca)
	if !ok1 || !ok2 || !caduca.After(emitida) || caduca.Sub(emitida) > maxVidaEmergenciaPanel {
		return OrdenEmergenciaPanel{}, errors.New("malformed validity dates")
	}
	if ahora.After(caduca) {
		return OrdenEmergenciaPanel{}, errors.New("the Central emergency order has expired")
	}
	return o, nil
}

// AplicarEmergenciaPanel cambia las claves fijadas si la orden vale y es para ellas.
func AplicarEmergenciaPanel(dir string, raiz *RaizDeConfianza, f EmergenciaPanelFirmada, ahora time.Time) (bool, error) {
	c, ok := LeerClavesFijadas(dir)
	if !ok {
		return false, nil
	}
	o, err := VerificarEmergenciaPanel(raiz, f, ahora)
	if err != nil {
		return false, err
	}
	emitida, _ := fechaAviso(o.Emitida)
	if previa, ok := fechaAviso(c.Emergencia); ok && !emitida.After(previa) {
		return false, nil
	}
	nuevas := ClavesPanelTras(c.Claves, o.ClavesPanel)
	if nuevas == nil {
		return false, nil
	}
	c.Claves, c.Emergencia = nuevas, o.Emitida
	return true, guardarClavesFijadas(dir, c)
}

// TraerEmergenciaPanel baja la orden de la copia estática y la aplica. Sin raíz o sin fichero
// (404, lo normal), nada.
func TraerEmergenciaPanel(ctx context.Context, cl *http.Client, estatica, dir string, raiz *RaizDeConfianza, ahora time.Time) (bool, error) {
	if raiz == nil || estatica == "" || dir == "" {
		return false, nil
	}
	if _, ok := LeerClavesFijadas(dir); !ok {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, estatica+"/"+FicheroEmergenciaPanel, nil)
	if err != nil {
		return false, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("Central emergency order: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return false, err
	}
	var f EmergenciaPanelFirmada
	if err := json.Unmarshal(b, &f); err != nil {
		return false, errors.New("the Central emergency order is not JSON")
	}
	return AplicarEmergenciaPanel(dir, raiz, f, ahora)
}
