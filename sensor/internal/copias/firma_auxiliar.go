// SPDX-License-Identifier: AGPL-3.0-only

package copias

// La orden «firma-copias» del actualizador, que copia.sh y restaurar.sh ejecutan en
// un contenedor de un instante de su imagen (sin red, sin capacidades, de solo
// lectura), igual que age:
//
//	firma-copias clave [comentario]            una privada nueva (OpenSSH) por la salida
//	firma-copias publica < privada             la línea de su pública
//	firma-copias firmar <privada> <copia> <nodo> <versión>   el .firma por la salida
//	firma-copias comprobar <pública> <firma>   0 si la firma del manifiesto es buena
//
// La privada nunca sale por la salida salvo en «clave», que es cuando se crea.

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// AuxiliarFirma corre la orden; devuelve el código de salida.
func AuxiliarFirma(args []string, entrada io.Reader, salida, errores io.Writer) int {
	mal := func(m string) int {
		fmt.Fprintln(errores, m)
		return 1
	}
	if len(args) == 0 {
		return mal("usage: firma-copias clave|publica|firmar|comprobar …")
	}
	switch args[0] {
	case "clave":
		comentario := "sugardaddy-backups"
		if len(args) > 1 {
			comentario = args[1]
		}
		priv, _, err := GenerarClaveFirma(comentario)
		if err != nil {
			return mal("could not create the signing key: " + err.Error())
		}
		_, _ = salida.Write(priv)
		return 0
	case "publica":
		b, err := io.ReadAll(io.LimitReader(entrada, 64*1024))
		if err != nil {
			return mal(err.Error())
		}
		_, pub, err := LeerClaveFirma(b)
		if err != nil {
			return mal(err.Error())
		}
		fmt.Fprintln(salida, pub)
		return 0
	case "firmar":
		if len(args) != 5 {
			return mal("usage: firma-copias firmar <private key> <backup> <node> <version>")
		}
		clave, err := os.ReadFile(args[1])
		if err != nil {
			return mal("cannot read the signing key: " + err.Error())
		}
		f, err := FirmarCopia(clave, args[2], args[3], args[4], time.Now())
		if err != nil {
			return mal("could not sign the backup: " + err.Error())
		}
		_, _ = salida.Write(f)
		return 0
	case "comprobar":
		if len(args) != 3 {
			return mal("usage: firma-copias comprobar <public key line> <signature file>")
		}
		f, err := os.ReadFile(args[2])
		if err != nil {
			return mal(err.Error())
		}
		if err := ComprobarManifiesto(f, strings.TrimSpace(args[1])); err != nil {
			return mal(err.Error())
		}
		fmt.Fprintln(salida, "ok")
		return 0
	}
	return mal("unknown operation " + args[0])
}
