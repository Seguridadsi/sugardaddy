// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// El contenedor sugardaddy-exo de la respuesta «bloquear-dominio» (pwsh y el
// módulo de Exchange Online, cientos de MB): no va en el compose del nodo. El
// actualizador pregunta a la consola si hace falta (apps/consola/src/lib/server/
// exo-nodo.ts: el conector está guardado o alguien lo ha probado hace poco) y lo
// arranca con la imagen de la versión firmada (EXO_IMAGEN en versiones.env), o lo
// quita. La consola le habla por la red interna; sale a Microsoft por una red suya
// con NAT, no por la del nodo. No guarda nada: el certificado del cliente le llega
// en cada orden y lo borra al acabar.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// NombreExo: el nombre del contenedor, que es también el que usa la consola
// (http://sugardaddy-exo:8080, el valor por defecto del conector).
const NombreExo = "sugardaddy-exo"

// EtiquetaExoImagen apunta en el contenedor con qué imagen se creó: si la versión
// trae otra, se rehace.
const EtiquetaExoImagen = "sugardaddy.exo.imagen"

// Exo lleva el contenedor sugardaddy-exo del nodo.
type Exo struct {
	Docker    *docker.Cliente
	Consola   string
	Token     string
	HTTP      *http.Client
	Local     string // la carpeta del nodo dentro del contenedor del actualizador
	Anfitrion string // la misma, en el anfitrión (NODO_DIR)
	Proyecto  string // el proyecto de compose del nodo (sugardaddy)
	Log       func(string, ...any)

	registrado string
}

var errExoSinRuta = errors.New("the console does not manage the sugardaddy-exo container yet")

// Vuelta pone o quita el contenedor según lo que diga la consola. Si la consola no
// contesta, se deja como está.
func (e *Exo) Vuelta(ctx context.Context) error {
	necesario, err := e.preguntar(ctx)
	if errors.Is(err, errExoSinRuta) {
		return nil
	}
	if err != nil {
		return err
	}
	versiones, _ := LeerEnv(filepath.Join(e.Local, "versiones.env"))
	imagen := strings.TrimSpace(versiones["EXO_IMAGEN"])
	actual, err := e.actual(ctx)
	if err != nil {
		return err
	}
	switch DecidirExo(necesario, imagen, actual, e.Proyecto+"_interna") {
	case ExoQuitar:
		e.log("sugardaddy-exo container removed", "motivo", motivoQuitar(necesario))
		return e.Docker.Borrar(ctx, actual.ID)
	case ExoSinImagen:
		e.log("sugardaddy-exo container needed, but this version has no image for it")
	case ExoCrear:
		return e.crear(ctx, imagen, actual)
	}
	return nil
}

// Lo que toca hacer con el contenedor en una vuelta.
const (
	ExoNada = iota
	ExoQuitar
	ExoSinImagen
	ExoCrear
)

// DecidirExo: pura. Se rehace si no está, si es de otra imagen, si no está en
// marcha o si ha perdido la red interna (un compose up que la rehízo).
func DecidirExo(necesario bool, imagen string, actual *docker.Contenedor, redInterna string) int {
	switch {
	case !necesario || imagen == "":
		if actual != nil {
			return ExoQuitar
		}
		if necesario {
			return ExoSinImagen
		}
		return ExoNada
	case actual == nil || actual.Labels[EtiquetaExoImagen] != imagen || actual.State != "running":
		return ExoCrear
	}
	if _, ok := actual.NetworkSettings.Networks[redInterna]; !ok {
		return ExoCrear
	}
	return ExoNada
}

func motivoQuitar(necesario bool) string {
	if necesario {
		return "no image in this version"
	}
	return "not needed"
}

func (e *Exo) log(m string, args ...any) {
	if e.Log == nil {
		return
	}
	clave := m + fmt.Sprint(args...)
	if clave == e.registrado {
		return
	}
	e.registrado = clave
	e.Log(m, args...)
}

func (e *Exo) actual(ctx context.Context) (*docker.Contenedor, error) {
	lista, err := e.Docker.ListarConEtiqueta(ctx, "sugardaddy.auxiliar=exo")
	if err != nil {
		return nil, err
	}
	for i := range lista {
		for _, n := range lista[i].Names {
			if strings.TrimPrefix(n, "/") == NombreExo {
				return &lista[i], nil
			}
		}
	}
	return nil, nil
}

func (e *Exo) preguntar(ctx context.Context) (bool, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.Consola+"/api/actualizador/exo", nil)
	req.Header.Set("Authorization", "Bearer "+e.Token)
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, errExoSinRuta
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("consola: %s", resp.Status)
	}
	var r struct {
		Necesario bool `json:"necesario"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, topeRespuestaConsola)).Decode(&r)
	return r.Necesario, err
}

// RedExo: la red con salida a Internet solo de sugardaddy-exo.
func (e *Exo) RedExo() string { return e.Proyecto + "_exo" }

func (e *Exo) crear(ctx context.Context, imagen string, anterior *docker.Contenedor) error {
	if err := e.Docker.AsegurarImagen(ctx, imagen); err != nil {
		return fmt.Errorf("sugardaddy-exo image: %w", err)
	}
	if anterior != nil {
		if err := e.Docker.Borrar(ctx, anterior.ID); err != nil && !docker.NoExiste(err) {
			return fmt.Errorf("previous sugardaddy-exo container: %w", err)
		}
	}
	if _, err := e.Docker.AsegurarRed(ctx, e.RedExo(), "", true); err != nil {
		return fmt.Errorf("sugardaddy-exo network: %w", err)
	}
	env, _ := LeerEnv(filepath.Join(e.Local, ".env"))
	ca := false
	if _, err := os.Stat(filepath.Join(e.Local, "proxy", "ca.crt")); err == nil && e.Anfitrion != "" {
		ca = true
	}
	id, err := e.Docker.Crear(ctx, NombreExo, ConfigExo(imagen, e.RedExo(), env, ca, e.Anfitrion))
	if err != nil {
		return fmt.Errorf("sugardaddy-exo container: %w", err)
	}
	if err := e.Docker.Conectar(ctx, e.Proyecto+"_interna", id, map[string]any{"Aliases": []string{NombreExo}}); err != nil {
		_ = e.Docker.Borrar(context.WithoutCancel(ctx), id)
		return fmt.Errorf("sugardaddy-exo on the internal network: %w", err)
	}
	if err := e.Docker.Arrancar(ctx, id); err != nil {
		_ = e.Docker.Borrar(context.WithoutCancel(ctx), id)
		return fmt.Errorf("sugardaddy-exo container: %w", err)
	}
	e.log("sugardaddy-exo container started", "imagen", imagen)
	return nil
}

// ConfigExo es el contenedor sugardaddy-exo: sin capacidades, raíz de solo lectura
// (escribe en /tmp, donde pwsh deja su caché y el servicio el PFX de cada orden),
// con tope de memoria y procesos, y el proxy de salida del nodo si lo hay.
func ConfigExo(imagen, red string, env map[string]string, ca bool, anfitrion string) map[string]any {
	entorno := []string{
		"PUERTO=8080",
		"HOME=/tmp",
		"POWERSHELL_TELEMETRY_OPTOUT=1",
		"DOTNET_CLI_TELEMETRY_OPTOUT=1",
	}
	if p := strings.TrimSpace(env["PROXY_SALIDA"]); p != "" {
		entorno = append(entorno, "HTTP_PROXY="+p, "HTTPS_PROXY="+p, "NO_PROXY="+strings.TrimSpace(env["PROXY_EXCEPCIONES"]))
	}
	var montajes []map[string]any
	if ca {
		// La CA corporativa del proxy, además de las del sistema (.NET y OpenSSL leen las dos carpetas).
		entorno = append(entorno, "SSL_CERT_DIR=/etc/ssl/certs:/proxy", "NODE_EXTRA_CA_CERTS=/proxy/ca.crt")
		montajes = append(montajes, map[string]any{
			"Type": "bind", "Source": filepath.Join(anfitrion, "proxy"), "Target": "/proxy", "ReadOnly": true,
		})
	}
	host := map[string]any{
		"NetworkMode":    red,
		"CapDrop":        []string{"ALL"},
		"ReadonlyRootfs": true,
		"SecurityOpt":    []string{"no-new-privileges"},
		"Tmpfs":          map[string]string{"/tmp": "rw,nosuid,nodev,size=256m"},
		"Memory":         int64(768) << 20,
		"PidsLimit":      int64(256),
		"RestartPolicy":  map[string]any{"Name": "unless-stopped"},
		"LogConfig":      docker.RegistrosAcotados(),
	}
	if len(montajes) > 0 {
		host["Mounts"] = montajes
	}
	return map[string]any{
		"Image": imagen,
		"Env":   entorno,
		"Labels": map[string]string{
			"sugardaddy.auxiliar": "exo",
			EtiquetaExoImagen:     imagen,
		},
		"HostConfig": host,
	}
}
