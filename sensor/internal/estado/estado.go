// SPDX-License-Identifier: AGPL-3.0-only

// Package estado guarda lo poco que el sensor tiene que recordar entre
// arranques: por dónde va leyendo cada registro, el último hash de su cadena
// y hasta dónde ha entregado. Si se pierde, la cadena se rompe y la consola
// lo ve: es preferible a que el sensor invente una continuidad.
package estado

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Estado struct {
	// Offsets de lectura de cada registro nativo, por trampa.
	Leido map[string]int64 `json:"leido"`
	// Inodo del registro que se estaba leyendo, por trampa: así se nota que el
	// honeypot lo ha rotado y se acaba de leer el anterior antes de seguir.
	// Puede ser el de un rotado que aún no se ha acabado.
	Inodos map[string]uint64 `json:"inodos,omitempty"`
	// Huella del principio de ese registro, por trampa: lo reconoce aunque
	// cambie de inodo (carpeta copiada o restaurada) o lo vacíen.
	Huellas map[string]string `json:"huellas,omitempty"`
	// Fecha de modificación (UnixNano) del registro cuando se leyó, por
	// trampa: si desaparece, los rotados posteriores son los que faltan.
	Modifs map[string]int64 `json:"modifs,omitempty"`
	// Eventos omitidos por los topes del sensor que aún no se han resumido
	// (ver ritmo.go en cmd/sensor): un reinicio no los pierde.
	Ritmo json.RawMessage `json:"ritmo,omitempty"`
	// Trampas paradas por el sensor porque sus registros pasaban de su cuota
	// y no se podía liberar lo ya leído, con el aviso para el cliente: siguen
	// paradas tras un reinicio hasta que su carpeta vuelve a caber.
	Paradas map[string]string `json:"paradas,omitempty"`
	// Eventos descartados con la cola de salida llena que aún no se han
	// resumido, por trampa (ver cola.go en cmd/sensor): un reinicio no los pierde.
	Descartados json.RawMessage `json:"descartados,omitempty"`
	// Hash de la última línea emitida a la cola de salida.
	UltimoHash string `json:"ultimoHash"`
	// Bytes de la cola de salida ya aceptados por la consola.
	Entregado int64 `json:"entregado"`
	// Líneas de la cola que la consola no conseguía procesar y se apartaron
	// para que el resto llegue (ver atasco.go en cmd/sensor), y la hora de la
	// última: el hecho entrega.apartadas.
	Apartadas      int       `json:"apartadas,omitempty"`
	UltimaApartada time.Time `json:"ultimaApartada,omitzero"`
	// Hora del último evento con una IP de atacante de verdad y del último
	// con la IP del propio motor: deciden red.ipOrigenReal (ver motor.HechoOrigen).
	OrigenReal   time.Time `json:"origenReal,omitzero"`
	OrigenOculto time.Time `json:"origenOculto,omitzero"`
}

func Cargar(dir string) (*Estado, error) {
	e := &Estado{Leido: map[string]int64{}, Inodos: map[string]uint64{}, Huellas: map[string]string{}, Modifs: map[string]int64{}, Paradas: map[string]string{}}
	b, err := os.ReadFile(filepath.Join(dir, "estado.json"))
	if errors.Is(err, os.ErrNotExist) {
		return e, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, e); err != nil {
		return nil, err
	}
	if e.Leido == nil {
		e.Leido = map[string]int64{}
	}
	if e.Inodos == nil {
		e.Inodos = map[string]uint64{}
	}
	if e.Modifs == nil {
		e.Modifs = map[string]int64{}
	}
	if e.Huellas == nil {
		e.Huellas = map[string]string{}
	}
	if e.Paradas == nil {
		e.Paradas = map[string]string{}
	}
	return e, nil
}

// Guardar escribe en un temporal y lo renombra: un corte de luz deja el
// estado anterior o el nuevo, nunca medio fichero. Para que esa promesa se
// cumpla de verdad hay que volcar a disco el temporal ANTES del rename (si no,
// el rename puede quedar apuntando a un fichero cuyos datos aún no se han
// escrito, y tras el corte estado.json sale vacío o a medias) y volcar el
// directorio DESPUÉS, para que el propio rename sea duradero.
func (e *Estado) Guardar(dir string) error {
	b, err := json.MarshalIndent(e, "", "\t")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "estado.json.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "estado.json")); err != nil {
		return err
	}
	// Volcar el directorio hace duradero el rename. Si falla, los datos ya están
	// escritos y renombrados: es mejor no romper el guardado por esto.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
