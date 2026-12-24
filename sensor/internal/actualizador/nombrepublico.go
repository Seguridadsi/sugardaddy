// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Nombre público con certificado de confianza (docs/diseno/nombre-publico.md).
//
// La consola dice si el nombre público está encendido y para qué nombre. El
// actualizador tiene la clave (certs/publico.key, que no sale nunca del nodo),
// pide el certificado con un CSR por la consola y, cuando lo tiene, lanza un
// auxiliar que lo deja en certs/publico.pem, pone NOMBRE_PUBLICO en .env y
// recrea https. Por qué un auxiliar, como en el cambio de CA: compose tiene que
// correr con la carpeta del nodo en su ruta del anfitrión (las rutas de
// compose.yml son relativas a ella), y el actualizador la monta en /nodo. El
// auxiliar mira que el 443 presenta el certificado nuevo para ese nombre; si
// no, deja el de antes y vuelve a recrear.
//
// Dos partes, para no frenar nada: Preparar (la consola, el CSR y la espera
// mientras el panel emite, que puede tardar minutos) va en su propia goroutine;
// Aplicar (el auxiliar) va en la vuelta del actualizador, después de mirar que
// no hay otro auxiliar cambiando el nodo, y nunca a la vez que ellos.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

const (
	// FicheroClavePublico y FicheroCertificadoPublico, dentro de la carpeta del
	// nodo: Caddy los ve en /certs (montada de solo lectura).
	FicheroClavePublico       = "certs/publico.key"
	FicheroCertificadoPublico = "certs/publico.pem"
	// FicheroClavePublicoNueva: una clave recién creada. No pasa a publico.key
	// hasta que el auxiliar pone su certificado, a la vez que él: si publico.key
	// cambiara antes, cualquier recreación de https daría a Caddy una clave que no
	// casa con publico.pem.
	FicheroClavePublicoNueva = "certs/publico.key.nuevo"
	// FicheroCertificadoPublicoAnterior: el que había antes del último cambio,
	// para volver a él si el nuevo no sale por el 443.
	FicheroCertificadoPublicoAnterior = "certs/publico.pem.anterior"
	// VariableNombrePublico es la de .env que enciende el sitio en Caddy.
	VariableNombrePublico = "NOMBRE_PUBLICO"
	// ConsultaNombrePublico: cada cuánto se pregunta a la consola si está
	// encendido y con qué nombre (un GET local, barato). Un cambio se atiende
	// en seguida, también el apagado.
	ConsultaNombrePublico = 2 * time.Minute
	// CadaNombrePublico: sin cambios en la consola, cada cuánto se mira si el
	// certificado necesita renovarse.
	CadaNombrePublico = 12 * time.Hour
	// ReintentoNombrePublico: tras un fallo, cuándo se vuelve a intentar.
	ReintentoNombrePublico = time.Hour
	// MargenNombrePublico: con menos vida que esto se pide otro certificado.
	MargenNombrePublico = 30 * 24 * time.Hour
	// PlazoEmisionPublico: cuánto se espera, en total, mientras el panel
	// contesta 202 (emitiendo); la emisión puede tardar hasta 8 minutos.
	PlazoEmisionPublico = 10 * time.Minute
	// Entre un 202 y el siguiente pedido, lo que diga «reintentar», entre estos dos.
	reintentarMinimo = 5
	reintentarMaximo = 60
	// topeCertificadoPublico: un certificado con su cadena no pasa de unos KB.
	topeCertificadoPublico = 64 << 10
)

// nombreDNS: solo un nombre de máquina normal, en minúsculas y con al menos
// tres partes (<etiqueta>.nodos.<dominio>). Va a .env y de ahí al Caddyfile:
// nada que pueda colar otra directiva.
var nombreDNS = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}$`)

// NombrePublicoValido dice si el nombre se puede poner en .env.
func NombrePublicoValido(n string) bool { return len(n) <= 253 && nombreDNS.MatchString(n) }

// NombreAuxiliarPublico: el nombre del contenedor del auxiliar hace de cerrojo.
func NombreAuxiliarPublico(proyecto string) string { return NombreAuxiliarCA(proyecto) + "-publico" }

// AuxiliarPublicoEnMarcha dice si hay un auxiliar poniendo el nombre público.
func AuxiliarPublicoEnMarcha(ctx context.Context, d *docker.Cliente, proyecto string) bool {
	c, err := d.Inspeccionar(ctx, NombreAuxiliarPublico(proyecto))
	if err != nil {
		return false
	}
	estado, _ := c["State"].(map[string]any)
	corriendo, _ := estado["Running"].(bool)
	return corriendo
}

// AsegurarClavePublico devuelve la clave ECDSA P-256 del nombre público, y la
// crea (0600) si no la hay o la que hay no sirve. La lee Caddy, que corre como
// root en su contenedor, igual que este: no hace falta abrirla a nadie más.
func AsegurarClavePublico(ruta string) (*ecdsa.PrivateKey, bool, error) {
	if fi, err := os.Lstat(ruta); err == nil && fi.Mode().IsRegular() {
		if k, err := LeerClavePublico(ruta); err == nil {
			if fi.Mode().Perm() != 0o600 {
				if err := os.Chmod(ruta, 0o600); err != nil {
					return nil, false, err
				}
			}
			return k, false, nil
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(ruta), 0o755); err != nil {
		return nil, false, err
	}
	// Un enlace u otra cosa en su sitio se quita: nunca se escribe a través de él.
	if fi, err := os.Lstat(ruta); err == nil && !fi.Mode().IsRegular() {
		if err := os.RemoveAll(ruta); err != nil {
			return nil, false, err
		}
	}
	if err := escribirAtomico(ruta, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, false, err
	}
	return k, true, nil
}

// ClavePublico devuelve la clave con la que pedir el certificado: la de
// publico.key si sirve (nueva false); si no, la de publico.key.nuevo, que se
// crea si no la hay (creada). publico.key no se toca aquí: la cambia el
// auxiliar junto con publico.pem.
func ClavePublico(dir string) (clave *ecdsa.PrivateKey, nueva, creada bool, err error) {
	ruta := filepath.Join(dir, FicheroClavePublico)
	if fi, err := os.Lstat(ruta); err == nil && fi.Mode().IsRegular() {
		if _, err := LeerClavePublico(ruta); err == nil {
			k, _, err := AsegurarClavePublico(ruta) // la que hay, con sus permisos en 0600
			return k, false, false, err
		}
	}
	k, creada, err := AsegurarClavePublico(filepath.Join(dir, FicheroClavePublicoNueva))
	return k, true, creada, err
}

// LeerClavePublico lee la clave (SEC 1 o PKCS #8); solo P-256.
func LeerClavePublico(ruta string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return nil, err
	}
	bloque, _ := pem.Decode(b)
	if bloque == nil {
		return nil, errors.New("the public address key is not PEM")
	}
	var k *ecdsa.PrivateKey
	switch bloque.Type {
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(bloque.Bytes)
	case "PRIVATE KEY":
		var cualquiera any
		cualquiera, err = x509.ParsePKCS8PrivateKey(bloque.Bytes)
		if err == nil {
			var ok bool
			if k, ok = cualquiera.(*ecdsa.PrivateKey); !ok {
				err = errors.New("the public address key is not ECDSA")
			}
		}
	default:
		err = fmt.Errorf("unexpected %s in the public address key", bloque.Type)
	}
	if err != nil {
		return nil, err
	}
	if k.Curve != elliptic.P256() {
		return nil, errors.New("the public address key is not P-256")
	}
	return k, nil
}

// CSRPublico es el pedido de certificado para ese nombre, y nada más.
func CSRPublico(clave *ecdsa.PrivateKey, nombre string) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: nombre},
		DNSNames: []string{nombre},
	}, clave)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ValidarCertificadoPublico comprueba lo que llega del panel antes de dárselo a
// Caddy: solo certificados, el primero para ese nombre exacto, con la clave del
// nodo, en vigor, y la cadena que lo firma. Un certificado que no casa con la
// clave no deja arrancar a Caddy: se corta aquí. Devuelve la hoja y la cadena.
func ValidarCertificadoPublico(b []byte, nombre string, clave *ecdsa.PrivateKey, ahora time.Time) (*x509.Certificate, []*x509.Certificate, error) {
	if len(b) == 0 {
		return nil, nil, errors.New("no certificate")
	}
	if len(b) > topeCertificadoPublico {
		return nil, nil, errors.New("the certificate is too big")
	}
	var certs []*x509.Certificate
	resto := b
	for {
		var bloque *pem.Block
		bloque, resto = pem.Decode(resto)
		if bloque == nil {
			break
		}
		if bloque.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected %s next to the certificate", bloque.Type)
		}
		c, err := x509.ParseCertificate(bloque.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, c)
	}
	if len(bytes.TrimSpace(resto)) > 0 || len(certs) == 0 {
		return nil, nil, errors.New("not a PEM certificate chain")
	}
	hoja := certs[0]
	if !slices.Contains(hoja.DNSNames, nombre) {
		return nil, nil, fmt.Errorf("the certificate is not for %s (it is for %s)", nombre, strings.Join(hoja.DNSNames, ", "))
	}
	pub, ok := hoja.PublicKey.(*ecdsa.PublicKey)
	if !ok || clave == nil || !pub.Equal(&clave.PublicKey) {
		return nil, nil, errors.New("the certificate does not match the node key")
	}
	if ahora.Before(hoja.NotBefore) || !ahora.Before(hoja.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate is not valid now (%s to %s)", hoja.NotBefore.UTC().Format(time.RFC3339), hoja.NotAfter.UTC().Format(time.RFC3339))
	}
	if len(certs) < 2 {
		return nil, nil, errors.New("the certificate comes without its chain")
	}
	if err := hoja.CheckSignatureFrom(certs[1]); err != nil {
		return nil, nil, fmt.Errorf("the chain does not sign the certificate: %w", err)
	}
	return hoja, certs[1:], nil
}

// PedidoPublico es lo que el actualizador le pasa al auxiliar.
type PedidoPublico struct {
	Imagen      string
	Nombre      string // vacío: quitar el nombre público
	Certificado []byte // PEM con la cadena
}

// NombrePublico es la parte del actualizador del nodo.
type NombrePublico struct {
	Docker    *docker.Cliente
	Consola   string
	Token     string
	HTTP      *http.Client
	Local     string // la carpeta del nodo dentro del contenedor
	Anfitrion string // la misma, en el anfitrión (NODO_DIR)
	Proyecto  string
	Red       string
	Log       func(string, ...any)
	// Lanzar corre el auxiliar y espera su resultado; en las pruebas, un doble.
	Lanzar func(ctx context.Context, p PedidoPublico) ResultadoCA
	Ahora  func() time.Time
	// Pausa: unidad de la espera de un 202 (cero: un segundo).
	Pausa time.Duration

	mu        sync.Mutex
	pendiente *PedidoPublico // listo para el auxiliar
	fallo     string         // lo que salió mal al aplicar, para contarlo en el siguiente pedido
	proxima   time.Time      // cuándo vuelve a mirar el certificado aunque nada cambie
	consulta  time.Time      // cuándo vuelve a preguntar a la consola
	visto     bool           // ya hubo una respuesta de la consola
	ultimo    estadoPublico  // lo último que dijo
}

// estadoPublico: lo que dice la consola.
type estadoPublico struct {
	activo bool
	nombre string
}

func (n *NombrePublico) ahora() time.Time {
	if n.Ahora != nil {
		return n.Ahora()
	}
	return time.Now()
}

func (n *NombrePublico) log(m string, args ...any) {
	if n.Log != nil {
		n.Log(m, args...)
	}
}

func (n *NombrePublico) volverEn(d time.Duration) {
	n.mu.Lock()
	n.proxima = n.ahora().Add(d)
	n.mu.Unlock()
}

// Pendiente dice si hay algo listo para el auxiliar (para las pruebas y el registro).
func (n *NombrePublico) Pendiente() *PedidoPublico {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pendiente
}

func (n *NombrePublico) dejar(p *PedidoPublico) {
	n.mu.Lock()
	n.pendiente = p
	n.mu.Unlock()
}

// Preparar pregunta a la consola cada 2 minutos y, si algo cambió (encendido,
// apagado, otro nombre), actúa en seguida: pide el certificado y lo deja listo
// para Aplicar, o deja listo quitarlo. Sin cambios, solo mira el certificado
// cada 12 h (al arrancar, y una hora después de un fallo). Se puede llamar a menudo.
func (n *NombrePublico) Preparar(ctx context.Context) error {
	n.mu.Lock()
	toca := !n.ahora().Before(n.consulta) && n.pendiente == nil
	n.mu.Unlock()
	if !toca {
		return nil
	}
	activo, nombre, err := n.preguntar(ctx)
	if err != nil {
		espera := ConsultaNombrePublico
		var e *errEsperar
		if errors.As(err, &e) {
			espera = e.espera
		}
		n.mu.Lock()
		n.consulta = n.ahora().Add(espera)
		n.mu.Unlock()
		return err
	}
	n.mu.Lock()
	n.consulta = n.ahora().Add(ConsultaNombrePublico)
	if activo == nil { // una consola anterior, sin la ruta
		n.mu.Unlock()
		return nil
	}
	estado := estadoPublico{*activo, nombre}
	cambio := !n.visto || estado != n.ultimo
	if !cambio && n.ahora().Before(n.proxima) {
		n.mu.Unlock()
		return nil
	}
	n.visto, n.ultimo = true, estado
	n.mu.Unlock()
	if err := n.preparar(ctx, estado); err != nil {
		espera := ReintentoNombrePublico
		var e *errEsperar
		if errors.As(err, &e) {
			espera = e.espera
		}
		n.volverEn(espera)
		if e != nil && e.normal {
			n.log(e.motivo)
			return nil
		}
		return err
	}
	n.volverEn(CadaNombrePublico)
	return nil
}

func (n *NombrePublico) preparar(ctx context.Context, estado estadoPublico) error {
	nombre := estado.nombre
	env, err := LeerEnv(filepath.Join(n.Local, ".env"))
	if err != nil {
		return err
	}
	if !estado.activo {
		if env[VariableNombrePublico] != "" {
			n.log("the public address was turned off in the console: removing it")
			n.dejar(&PedidoPublico{})
		}
		return nil
	}
	if nombre == "" {
		return nil // encendido, pero la consola aún no tiene el nombre
	}
	if !NombrePublicoValido(nombre) {
		return fmt.Errorf("the console gave an invalid public address %q", nombre)
	}
	clave, _, creada, err := ClavePublico(n.Local)
	if err != nil {
		return fmt.Errorf("public address key: %w", err)
	}
	if creada {
		n.log("public address key created; it takes the place of publico.key together with its certificate")
	}
	// El que hay vale si es para ese nombre, con esta clave y le queda vida.
	if actual, err := os.ReadFile(filepath.Join(n.Local, FicheroCertificadoPublico)); err == nil {
		if hoja, _, err := ValidarCertificadoPublico(actual, nombre, clave, n.ahora()); err == nil && hoja.NotAfter.Sub(n.ahora()) > MargenNombrePublico {
			if env[VariableNombrePublico] == nombre {
				return nil
			}
			// El certificado está, pero .env no lo enciende (una copia
			// restaurada, un .env rehecho): solo falta ponerlo.
			n.dejar(&PedidoPublico{Nombre: nombre, Certificado: actual})
			return nil
		}
	}
	csr, err := CSRPublico(clave, nombre)
	if err != nil {
		return err
	}
	cert, err := n.pedir(ctx, csr)
	if err != nil {
		return err
	}
	if _, _, err := ValidarCertificadoPublico(cert, nombre, clave, n.ahora()); err != nil {
		return fmt.Errorf("certificate from the console for %s: %w", nombre, err)
	}
	n.log("public address certificate received", "nombre", nombre)
	n.dejar(&PedidoPublico{Nombre: nombre, Certificado: cert})
	return nil
}

// preguntar: GET /api/actualizador/nombre-publico. activo nil: una consola
// anterior, sin la ruta.
func (n *NombrePublico) preguntar(ctx context.Context) (*bool, string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, n.Consola+"/api/actualizador/nombre-publico", nil)
	req.Header.Set("Authorization", "Bearer "+n.Token)
	resp, err := n.HTTP.Do(req)
	if err != nil {
		// La consola aún no contesta (el nodo está arrancando): se repite en un minuto.
		return nil, "", &errEsperar{espera: time.Minute, motivo: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("consola: %s", resp.Status)
	}
	var r struct {
		Activo bool   `json:"activo"`
		Nombre string `json:"nombre"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, topeRespuestaConsola)).Decode(&r); err != nil {
		return nil, "", err
	}
	return &r.Activo, strings.TrimSpace(r.Nombre), nil
}

// pedir: POST /api/actualizador/nombre-publico con el CSR. Con 202 espera lo
// que diga el panel y repite la misma petición, que es idempotente. Si la
// última vez no se pudo poner el certificado, lo cuenta en «error»: la
// consola lo guarda con el estado.
func (n *NombrePublico) pedir(ctx context.Context, csr []byte) ([]byte, error) {
	n.mu.Lock()
	cuerpo := map[string]string{"csr": string(csr)}
	if n.fallo != "" {
		cuerpo["error"] = n.fallo
	}
	n.mu.Unlock()
	b, _ := json.Marshal(cuerpo)
	pausa := n.Pausa
	if pausa == 0 {
		pausa = time.Second
	}
	// Plazo total mientras el panel emite (en las pruebas, con Pausa, más corto).
	limite := time.Now().Add(time.Duration(PlazoEmisionPublico.Seconds()) * pausa)
	for intento := 1; ; intento++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, n.Consola+"/api/actualizador/nombre-publico", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+n.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := n.HTTP.Do(req)
		if err != nil {
			return nil, &errEsperar{espera: time.Minute, motivo: err.Error()}
		}
		var r struct {
			Certificado string `json:"certificado"`
			Resultado   string `json:"resultado"`
			Detalle     string `json:"detalle"`
			Reintentar  int    `json:"reintentar"`
		}
		errJSON := json.NewDecoder(io.LimitReader(resp.Body, topeRespuestaConsola)).Decode(&r)
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			if errJSON != nil {
				return nil, fmt.Errorf("console answer: %w", errJSON)
			}
			n.mu.Lock()
			n.fallo = ""
			n.mu.Unlock()
			return []byte(r.Certificado), nil
		case http.StatusAccepted:
			espera := time.Duration(min(max(r.Reintentar, reintentarMinimo), reintentarMaximo)) * pausa
			if time.Now().Add(espera).After(limite) {
				return nil, fmt.Errorf("the certificate is still being issued after %d attempts in %s; it will be asked again", intento, PlazoEmisionPublico)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(espera):
			}
		case http.StatusTooManyRequests:
			// Cupo de Let's Encrypt: se vuelve cuando diga el panel (entre una hora y una semana).
			espera := min(max(time.Duration(r.Reintentar)*time.Second, ReintentoNombrePublico), 7*24*time.Hour)
			return nil, &errEsperar{espera: espera, motivo: "the panel is over its certificate quota; asking again in " + espera.String()}
		case http.StatusConflict:
			// El panel aún no conoce este nodo (registro-desconocido) o su nombre
			// (sin-nombre): pasa al dar de alta o al encender, no es una avería.
			motivo := strings.TrimSpace(r.Resultado + " " + r.Detalle)
			if motivo == "" {
				motivo = resp.Status
			}
			return nil, &errEsperar{espera: ReintentoNombrePublico, normal: true,
				motivo: "public address: the panel is not ready for this node yet (" + motivo + "); asking again in " + ReintentoNombrePublico.String()}
		case http.StatusNotFound:
			return nil, errors.New("the console does not issue public certificates yet")
		default:
			detalle := strings.TrimSpace(r.Resultado + " " + r.Detalle)
			return nil, fmt.Errorf("consola: %s %s", resp.Status, detalle)
		}
	}
}

// errEsperar: un fallo tras el que se vuelve a preguntar más tarde de lo normal.
type errEsperar struct {
	espera time.Duration
	motivo string
	normal bool // un estado de espera previsto: se registra como información, no como fallo
}

func (e *errEsperar) Error() string { return e.motivo }

// Aplicar lanza el auxiliar con lo que dejó Preparar, si hay algo. Va en la
// vuelta del actualizador, que ya ha mirado que no hay otro auxiliar en marcha.
func (n *NombrePublico) Aplicar(ctx context.Context) error {
	p := n.Pendiente()
	if p == nil {
		return nil
	}
	if n.Docker != nil && (AuxiliarEnMarcha(ctx, n.Docker, n.Proyecto) || AuxiliarCAEnMarcha(ctx, n.Docker, n.Proyecto) || AuxiliarPublicoEnMarcha(ctx, n.Docker, n.Proyecto)) {
		return nil
	}
	versiones, err := LeerEnv(filepath.Join(n.Local, "versiones.env"))
	if err != nil || versiones["ACTUALIZADOR_IMAGEN"] == "" {
		err := errors.New("versiones.env does not say which updater image to use for the public address helper")
		n.terminar(err)
		return err
	}
	p.Imagen = versiones["ACTUALIZADOR_IMAGEN"]
	lanzar := n.Lanzar
	if lanzar == nil {
		lanzar = n.lanzarContenedor
	}
	r := lanzar(ctx, *p)
	if r.Estado != CAAplicada {
		err := errors.New(r.Detalle)
		n.terminar(err)
		return err
	}
	n.terminar(nil)
	n.log("public address", "detalle", r.Detalle)
	return nil
}

// terminar suelta lo pendiente. Tras un fallo se vuelve a intentar en una hora
// (pidiendo otra vez: el panel devuelve el mismo certificado sin emitir otro).
func (n *NombrePublico) terminar(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pendiente = nil
	if err == nil {
		n.fallo = ""
		return
	}
	n.fallo = err.Error()
	if len(n.fallo) > 2000 {
		n.fallo = n.fallo[len(n.fallo)-2000:]
	}
	n.proxima = n.ahora().Add(ReintentoNombrePublico)
}

// lanzarContenedor corre el auxiliar con la orden nombre-publico: el socket
// (para compose), la carpeta del nodo en su ruta y nada más. Fuera de la red
// del proyecto mientras compose recrea https; entra en ella para comprobar el 443.
func (n *NombrePublico) lanzarContenedor(ctx context.Context, p PedidoPublico) ResultadoCA {
	fallo := func(m string, err error) ResultadoCA {
		return ResultadoCA{Estado: CAFallida, Detalle: m + ": " + err.Error(), Cuando: n.ahora().UTC().Format(time.RFC3339)}
	}
	if n.Anfitrion == "" {
		return fallo("public address helper", errors.New("NODO_DIR is not set"))
	}
	nombre := NombreAuxiliarPublico(n.Proyecto)
	if err := n.Docker.Borrar(ctx, nombre); err != nil && !docker.NoExiste(err) {
		return fallo("previous public address helper", err)
	}
	if err := n.Docker.AsegurarImagen(ctx, p.Imagen); err != nil {
		return fallo("updater image", err)
	}
	id, err := n.Docker.Crear(ctx, nombre, map[string]any{
		"Image": p.Imagen,
		"Cmd":   []string{"nombre-publico"},
		"Env": []string{
			"CA_DIR=" + n.Anfitrion,
			"CA_PROYECTO=" + n.Proyecto,
			"CA_RED=" + n.Red,
			"PUBLICO_NOMBRE=" + p.Nombre,
			"PUBLICO_CERTIFICADO=" + base64.StdEncoding.EncodeToString(p.Certificado),
		},
		"Labels": map[string]string{"sugardaddy.auxiliar": "nombre-publico"},
		"HostConfig": map[string]any{
			"Binds":          []string{"/var/run/docker.sock:/var/run/docker.sock", n.Anfitrion + ":" + n.Anfitrion},
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges"},
			"Tmpfs":          map[string]string{"/tmp": "rw,nosuid,size=64m"},
			"NetworkMode":    "bridge",
			"RestartPolicy":  map[string]string{"Name": "no"},
			"LogConfig":      docker.RegistrosAcotados(),
		},
	})
	if err != nil {
		return fallo("public address helper", err)
	}
	if err := n.Docker.Arrancar(ctx, id); err != nil {
		_ = n.Docker.Borrar(context.WithoutCancel(ctx), id)
		return fallo("public address helper", err)
	}
	espera, cancelar := context.WithTimeout(ctx, EsperaCambioCA+time.Minute)
	defer cancelar()
	codigo, err := n.Docker.Esperar(espera, id)
	if err != nil {
		return fallo("public address helper", err)
	}
	salida, _ := n.Docker.Salida(ctx, id, 30)
	_ = n.Docker.Borrar(context.WithoutCancel(ctx), id)
	return LeerResultadoCA(salida, codigo)
}

// CambioPublico es el trabajo del auxiliar: poner (o quitar) el nombre público
// en el nodo y recrear https. Siempre devuelve un resultado; «fallida» deja el
// nodo como estaba.
type CambioPublico struct {
	Dir         string // carpeta del nodo, en la misma ruta que en el anfitrión
	Proyecto    string
	Red         string // la red del proyecto, para comprobar el 443 desde dentro
	Nombre      string // vacío: quitarlo
	Certificado []byte
	Docker      *docker.Cliente
	Binario     string // docker-compose
	Log         func(string, ...any)
	// Comprobar mira que el 443, con SNI nombre, presenta ese certificado. Por
	// defecto, desde la red del proyecto; en las pruebas, un doble.
	Comprobar func(ctx context.Context, nombre string, hoja *x509.Certificate, cadena []*x509.Certificate) error
	Ahora     func() time.Time
	Pausa     time.Duration
}

func (c *CambioPublico) ruta(n string) string { return filepath.Join(c.Dir, n) }

func (c *CambioPublico) ca() *CambioCA {
	return &CambioCA{Dir: c.Dir, Proyecto: c.Proyecto, Docker: c.Docker, Binario: c.Binario, Log: c.Log, Ahora: c.Ahora, Pausa: c.Pausa}
}

func (c *CambioPublico) ahora() time.Time {
	if c.Ahora != nil {
		return c.Ahora()
	}
	return time.Now()
}

func (c *CambioPublico) log(m string, args ...any) {
	if c.Log != nil {
		c.Log(m, args...)
	}
}

func (c *CambioPublico) resultado(estado, detalle string) ResultadoCA {
	return ResultadoCA{Estado: estado, Detalle: strings.TrimSpace(detalle), Cuando: c.ahora().UTC().Format(time.RFC3339)}
}

// previoPublico: lo que había antes del cambio, para volver a ello.
type previoPublico struct {
	nombre     string            // NOMBRE_PUBLICO en .env
	pem        []byte            // certs/publico.pem (nil: no lo había)
	clave      *ecdsa.PrivateKey // la clave con la que casa ese pem (nil: ninguna que sirva)
	claveNueva bool              // se pasó publico.key.nuevo a publico.key
	claveBytes []byte            // publico.key de antes, tal cual (nil: no lo había)
}

// clavePara busca la clave del certificado: la de publico.key o, si con esa no
// casa, la nueva de publico.key.nuevo (que aún hay que pasar a publico.key).
func (c *CambioPublico) clavePara() (clave *ecdsa.PrivateKey, nueva bool, hoja *x509.Certificate, cadena []*x509.Certificate, err error) {
	clave, err = LeerClavePublico(c.ruta(FicheroClavePublico))
	if err == nil {
		if hoja, cadena, err = ValidarCertificadoPublico(c.Certificado, c.Nombre, clave, c.ahora()); err == nil {
			return clave, false, hoja, cadena, nil
		}
	} else {
		err = fmt.Errorf("public address key: %w", err)
	}
	if fi, errN := os.Lstat(c.ruta(FicheroClavePublicoNueva)); errN == nil && fi.Mode().IsRegular() {
		if k, errN := LeerClavePublico(c.ruta(FicheroClavePublicoNueva)); errN == nil {
			if h, cad, errN := ValidarCertificadoPublico(c.Certificado, c.Nombre, k, c.ahora()); errN == nil {
				return k, true, h, cad, nil
			}
		}
	}
	return nil, false, nil, nil, err
}

// Aplicar pone el certificado y el nombre, recrea https y lo comprueba. Si la
// clave es nueva, pasa de publico.key.nuevo a publico.key justo junto con el
// certificado, y al volver atrás se deshacen las dos.
func (c *CambioPublico) Aplicar(ctx context.Context) ResultadoCA {
	env, err := LeerEnv(c.ruta(".env"))
	if err != nil {
		return c.resultado(CAFallida, "cannot read .env: "+err.Error())
	}
	antes := previoPublico{nombre: env[VariableNombrePublico]}
	if c.Nombre == "" {
		return c.quitar(ctx, antes.nombre)
	}
	if !NombrePublicoValido(c.Nombre) {
		return c.resultado(CAFallida, "invalid public address "+c.Nombre)
	}
	clave, nueva, hoja, cadena, err := c.clavePara()
	if err != nil {
		return c.resultado(CAFallida, "the certificate for "+c.Nombre+" was not used: "+err.Error())
	}
	antes.claveNueva = nueva
	antes.clave = clave
	if nueva {
		antes.clave = nil
		if fi, err := os.Lstat(c.ruta(FicheroClavePublico)); err == nil && fi.Mode().IsRegular() {
			antes.claveBytes, _ = os.ReadFile(c.ruta(FicheroClavePublico))
			antes.clave, _ = LeerClavePublico(c.ruta(FicheroClavePublico))
		}
	}
	// El de antes se guarda, por si el nuevo no sale por el 443.
	previo, errPrevio := os.ReadFile(c.ruta(FicheroCertificadoPublico))
	if errPrevio == nil {
		antes.pem = previo
		if !nueva && bytes.Equal(previo, c.Certificado) && antes.nombre == c.Nombre {
			return c.resultado(CAAplicada, "the console already answers at https://"+c.Nombre+" with this certificate")
		}
		if err := escribirAtomico(c.ruta(FicheroCertificadoPublicoAnterior), previo, 0o644); err != nil {
			return c.resultado(CAFallida, "could not keep the previous certificate: "+err.Error())
		}
	}
	if err := c.ponerPar(c.Certificado, nueva); err != nil {
		return c.volver(ctx, antes, "could not write the certificate: "+err.Error())
	}
	if err := fijarEnv(c.ruta(".env"), VariableNombrePublico, c.Nombre); err != nil {
		return c.volver(ctx, antes, ".env: "+err.Error())
	}
	c.log("console HTTPS: adding the public address", "nombre", c.Nombre, "caduca", hoja.NotAfter.UTC().Format(time.RFC3339), "clave_nueva", nueva)
	if out, err := c.ca().recrearHttps(ctx); err != nil {
		return c.volver(ctx, antes, fmt.Sprintf("%v\n%s", err, cola(out, 10)))
	}
	comprobar := c.Comprobar
	if comprobar == nil {
		comprobar = c.comprobarDesdeLaRed
	}
	if err := comprobar(ctx, c.Nombre, hoja, cadena); err != nil {
		return c.volver(ctx, antes, "the console did not answer at "+c.Nombre+" with the new certificate: "+err.Error())
	}
	return c.resultado(CAAplicada, "the console answers at https://"+c.Nombre+" with a certificate valid until "+hoja.NotAfter.UTC().Format("2006-01-02"))
}

// ponerPar escribe publico.pem y, con clave nueva, pasa publico.key.nuevo a
// publico.key: los dos ficheros se preparan antes y se cambian con dos rename
// seguidos, para que Caddy no vea nunca una clave sin su certificado.
func (c *CambioPublico) ponerPar(cert []byte, nueva bool) error {
	pemRuta := c.ruta(FicheroCertificadoPublico)
	tmp := pemRuta + ".tmp"
	if err := os.WriteFile(tmp, cert, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	// Un enlace u otra cosa en su sitio se quita: nunca se escribe a través de él.
	for _, r := range []string{pemRuta, c.ruta(FicheroClavePublico)} {
		if fi, err := os.Lstat(r); err == nil && !fi.Mode().IsRegular() && (nueva || r == pemRuta) {
			_ = os.RemoveAll(r)
		}
	}
	if nueva {
		if err := os.Chmod(c.ruta(FicheroClavePublicoNueva), 0o600); err != nil {
			return err
		}
		if err := os.Rename(c.ruta(FicheroClavePublicoNueva), c.ruta(FicheroClavePublico)); err != nil {
			return err
		}
	}
	return os.Rename(tmp, pemRuta)
}

// quitar: el nombre público se apagó en la consola. Se quita de .env y se
// recrea https; el certificado y la clave se quedan (no estorban: sin la
// variable, Caddy no los lee) por si se vuelve a encender.
func (c *CambioPublico) quitar(ctx context.Context, anterior string) ResultadoCA {
	if anterior == "" {
		return c.resultado(CAAplicada, "the public address is off")
	}
	if err := fijarEnv(c.ruta(".env"), VariableNombrePublico, ""); err != nil {
		return c.resultado(CAFallida, ".env: "+err.Error())
	}
	c.log("console HTTPS: removing the public address", "nombre", anterior)
	if out, err := c.ca().recrearHttps(ctx); err != nil {
		detalle := fmt.Sprintf("%v\n%s", err, cola(out, 10))
		if err := fijarEnv(c.ruta(".env"), VariableNombrePublico, anterior); err != nil {
			detalle += "\n.env could not be restored: " + err.Error()
		} else if out, err := c.ca().recrearHttps(context.WithoutCancel(ctx)); err != nil {
			detalle += "\nhttps did not come up as before either: " + err.Error() + "\n" + cola(out, 5)
		}
		return c.resultado(CAFallida, detalle)
	}
	return c.resultado(CAAplicada, "the public address "+anterior+" was removed")
}

// volver deja la clave, el certificado y el .env de antes y recrea https. Una
// clave nueva vuelve a publico.key.nuevo (el siguiente pedido la reutiliza y el
// panel devuelve el mismo certificado). El certificado de antes solo vuelve a
// encenderse si casa con la clave de antes (si no, Caddy no arrancaría): si
// no, el nombre público se quita.
func (c *CambioPublico) volver(ctx context.Context, antes previoPublico, motivo string) ResultadoCA {
	if c.Docker != nil && c.Red != "" {
		_ = c.Docker.Desconectar(context.WithoutCancel(ctx), c.Red, NombreAuxiliarPublico(c.Proyecto))
	}
	c.log("going back to the previous public address certificate", "motivo", motivo)
	detalle := motivo
	sirve := antes.pem != nil && antes.nombre != "" && antes.clave != nil
	if sirve {
		if _, _, err := ValidarCertificadoPublico(antes.pem, antes.nombre, antes.clave, c.ahora()); err != nil {
			sirve = false
		}
	}
	var errs []error
	_ = os.Remove(c.ruta(FicheroCertificadoPublico) + ".tmp")
	if antes.claveNueva {
		clave := c.ruta(FicheroClavePublico)
		// Si ya pasó a publico.key, vuelve a ser la nueva.
		if _, err := os.Lstat(c.ruta(FicheroClavePublicoNueva)); errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(clave, c.ruta(FicheroClavePublicoNueva)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if antes.claveBytes != nil {
			errs = append(errs, escribirAtomico(clave, antes.claveBytes, 0o600))
		} else if err := os.Remove(clave); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if antes.pem != nil {
		errs = append(errs, escribirAtomico(c.ruta(FicheroCertificadoPublico), antes.pem, 0o644))
	} else if err := os.Remove(c.ruta(FicheroCertificadoPublico)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if sirve {
		errs = append(errs, fijarEnv(c.ruta(".env"), VariableNombrePublico, antes.nombre))
		detalle += "\nThe console went back to the previous certificate of " + antes.nombre + "."
	} else {
		errs = append(errs, fijarEnv(c.ruta(".env"), VariableNombrePublico, ""))
		detalle += "\nThe console stays on its usual address only."
	}
	if err := errors.Join(errs...); err != nil {
		detalle += "\nThe previous files could not be restored: " + err.Error()
	}
	if out, err := c.ca().recrearHttps(context.WithoutCancel(ctx)); err != nil {
		detalle += "\nhttps did not come up as before either: " + err.Error() + "\n" + cola(out, 5)
	}
	return c.resultado(CAFallida, detalle)
}

// comprobarDesdeLaRed entra en la red del proyecto y abre el 443 de Caddy con
// SNI el nombre público: tiene que presentar justo ese certificado, firmado por
// su cadena. Caddy puede tardar un poco en escuchar: se reintenta.
func (c *CambioPublico) comprobarDesdeLaRed(ctx context.Context, nombre string, hoja *x509.Certificate, cadena []*x509.Certificate) error {
	aux := NombreAuxiliarPublico(c.Proyecto)
	if err := c.Docker.Conectar(ctx, c.Red, aux, nil); err != nil {
		var e *docker.ErrAPI
		if !errors.As(err, &e) || e.Codigo != http.StatusForbidden {
			return fmt.Errorf("cannot join %s: %w", c.Red, err)
		}
	}
	defer func() { _ = c.Docker.Desconectar(context.WithoutCancel(ctx), c.Red, aux) }()
	var ultimo error
	for i := 0; i < 20; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
		if ultimo = ProbarCertificadoPublico(ctx, "https:443", nombre, hoja, cadena); ultimo == nil {
			return nil
		}
	}
	return ultimo
}

// ProbarCertificadoPublico abre TLS a destino con SNI nombre y mira que el
// servidor presenta la hoja esperada. Confía solo en la cadena del propio
// certificado (el contenedor no necesita las raíces del sistema).
func ProbarCertificadoPublico(ctx context.Context, destino, nombre string, hoja *x509.Certificate, cadena []*x509.Certificate) error {
	raices := x509.NewCertPool()
	for _, c := range cadena {
		raices.AddCert(c)
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		RootCAs: raices, ServerName: nombre, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(hoja) {
				return errors.New("the console presents another certificate")
			}
			return nil
		},
	}}
	cx, cancelar := context.WithTimeout(ctx, 10*time.Second)
	defer cancelar()
	conn, err := d.DialContext(cx, "tcp", destino)
	if err != nil {
		return err
	}
	return conn.Close()
}
