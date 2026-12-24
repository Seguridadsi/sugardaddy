// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

/*
 * La grabación de la terminal de una sesión de Cowrie (ttylog) para repetirla
 * tecla a tecla en la consola. La trampa la escribe en su volumen (parámetro
 * grabarSesion, apagado de serie) y, al cerrar la sesión, apunta
 * cowrie.log.closed con la ruta (ttylog), el sha256 de lo tecleado (shasum) y
 * si ya había otra igual (duplicate). El sensor la saca del contenedor como un
 * binario capturado (artefactos.go) y la sube con tipo «ttylog». Ver
 * docs/diseno/grabacion-sesiones.md.
 *
 * Formato (cowrie/core/ttylog.py): registros con una cabecera de 24 bytes
 * <iLiiLL (operación, tty, longitud, dirección, segundos, microsegundos) y,
 * tras un OP_WRITE, sus datos.
 */

const (
	tipoTtylog = "ttylog"
	// Tope de lo que se saca del contenedor. La trampa graba como mucho 256 KiB
	// de datos por sesión (TTYLOG_TOPE_SESION), pero cada escritura lleva su
	// cabecera de 24 bytes: en el peor caso, una tecla por registro, son 25
	// bytes por byte de datos más la apertura y el cierre. 7 MiB lo cubre.
	topeTtylog = 7 << 20

	ttyCabecera   = 24
	ttyOpEscribir = 3
	ttySalida     = 2
)

// hashEntradaTtylog es ttylog_inputhash de Cowrie: el sha256 de todos los
// datos salvo lo que vio el atacante (OP_WRITE con dirección de salida). Con
// él nombra Cowrie el fichero y lo apunta en shasum. Una cabecera incompleta
// termina la lectura, como en Cowrie; unos datos cortados cuentan lo que haya.
func hashEntradaTtylog(b []byte) string {
	h := sha256.New()
	for len(b) >= ttyCabecera {
		op := int32(binary.LittleEndian.Uint32(b[0:4]))
		largo := int32(binary.LittleEndian.Uint32(b[8:12]))
		dir := int32(binary.LittleEndian.Uint32(b[12:16]))
		b = b[ttyCabecera:]
		if largo < 0 {
			break
		}
		n := min(int(largo), len(b))
		if op != ttyOpEscribir || dir != ttySalida {
			h.Write(b[:n])
		}
		b = b[n:]
	}
	return hex.EncodeToString(h.Sum(nil))
}
