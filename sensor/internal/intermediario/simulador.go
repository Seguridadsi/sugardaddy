// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/kinomakino/sugardaddy/sensor/internal/simulacion"
)

// CabeceraSimulacion lleva, en la creación del simulador, su orden de activación firmada y
// su prueba (simulacion.Carga en JSON y base64). La misma que simulacion.Cabecera.
const CabeceraSimulacion = "X-Sugardaddy-Simulacion"

// La red del simulador (simulacion.Red y simulacion.Puente): un puente propio, sin
// comunicación entre contenedores ni salida a internet. Desde ahí solo llega a los puertos
// que publican las trampas en la máquina.
const (
	RedSimulador    = "sugardaddy-simulador"
	PuenteSimulador = "sd-simul0"
)

// simulador: el simulador de adversarios (docs/diseno/simulador.md). Lo común ya ha pasado
// (capacidades fuera, sin privilegios nuevos, topes); aquí, que el nodo lo admita, que su
// único montaje sea la licencia de solo lectura y lo que decide Reglas.Simulador.
func (r Reglas) simulador(p Peticion) error {
	if r.Simulador == nil {
		return rechazar("this node does not run adversary simulation")
	}
	h := p.Config["HostConfig"].(map[string]any)
	if m, ok := h["Mounts"]; ok {
		l, _ := m.([]any)
		if len(l) != 1 {
			return rechazar("the simulator mounts only the node license")
		}
		x, _ := l[0].(map[string]any)
		if err := clavesCerradas(x, "HostConfig.Mounts[0]", "Type", "Source", "Target", "ReadOnly"); err != nil {
			return err
		}
		ro, _ := x["ReadOnly"].(bool)
		if str(x["Type"]) != "bind" || str(x["Target"]) != rutaLicencia || !ro ||
			filepath.Clean(str(x["Source"])) != filepath.Join(filepath.Clean(r.Datos), "licencia.json") {
			return rechazar("the simulator mounts only the node license, read-only")
		}
		if err := r.montable(str(x["Source"])); err != nil {
			return err
		}
	}
	if err := r.Simulador(p.Config, p.Simulacion); err != nil {
		return rechazar("%s", err.Error())
	}
	return nil
}

// redSimulador: la red del simulador, con las mismas opciones que una de trampas.
func redSimulador(opts map[string]any) error {
	if opts["com.docker.network.bridge.enable_icc"] != "false" || opts["com.docker.network.bridge.enable_ip_masquerade"] != "false" {
		return rechazar("the simulator network isolates its containers and has no way out (enable_icc=false, enable_ip_masquerade=false)")
	}
	for k, v := range opts {
		switch k {
		case "com.docker.network.bridge.enable_icc", "com.docker.network.bridge.enable_ip_masquerade":
		case OpcionNombrePuente:
			if v != PuenteSimulador {
				return rechazar("the simulator bridge must be named %s", PuenteSimulador)
			}
		default:
			return rechazar("bridge option %q is not allowed", k)
		}
	}
	if opts[OpcionNombrePuente] != PuenteSimulador {
		return rechazar("the simulator bridge must be named %s", PuenteSimulador)
	}
	return nil
}

// limitarSimulador: antes de arrancar el simulador, su red queda limitada a los puertos de
// trampa que sd-motor aceptó al crearlo (SD_DESTINOS). Si no se puede, no arranca. Va en
// cada arranque, no solo en el primero: un reinicio de la máquina vacía el cortafuegos.
func (s *Servidor) limitarSimulador(ctx context.Context, id string) error {
	var c struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
			Env    []string          `json:"Env"`
		} `json:"Config"`
	}
	if _, err := s.pedir(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", &c); err != nil {
		return err
	}
	if c.Config.Labels[EtiquetaSimulador] == "" {
		return nil
	}
	var destinos, crudoAlcance, crudoReleIPs string
	for _, e := range c.Config.Env {
		if v, ok := strings.CutPrefix(e, "SD_DESTINOS="); ok {
			destinos = v
		}
		if v, ok := strings.CutPrefix(e, "SD_ALCANCE="); ok {
			crudoAlcance = v
		}
		if v, ok := strings.CutPrefix(e, "SD_RELE_IPS="); ok {
			crudoReleIPs = v
		}
	}
	// Baliza (fase 4, con relé): no llama a ninguna trampa ni al alcance; solo sale al relé por
	// las IPv4 que resolvió la consola (SD_RELE_IPS), en el 443. Fase 4 con alcance: los
	// destinos son «IPv4:puerto» y la tabla se limita a esos puertos y a los rangos aprobados.
	// Fase 3: los destinos son los puertos de las trampas propias, sin rangos.
	var puertos []int
	var alcance []netip.Prefix
	var rele []netip.Addr
	switch {
	case crudoReleIPs != "":
		var err error
		if rele, err = simulacion.ReleIPs(crudoReleIPs); err != nil {
			return rechazar("%s", err.Error())
		}
	case crudoAlcance != "":
		var err error
		if puertos, err = simulacion.PuertosDestinos(destinos); err != nil {
			return rechazar("%s", err.Error())
		}
		if alcance, err = simulacion.Alcance(crudoAlcance); err != nil {
			return rechazar("%s", err.Error())
		}
	default:
		var err error
		if puertos, err = simulacion.Destinos(destinos); err != nil {
			return rechazar("%s", err.Error())
		}
	}
	if s.RedSimulador == nil {
		return rechazar("this node cannot limit the simulator network (nftables)")
	}
	if err := s.RedSimulador(ctx, puertos, alcance, rele); err != nil {
		return rechazar("the simulator network could not be limited to its decoys: %s", err.Error())
	}
	slog.Info("sd-motor: simulator network limited", "ejercicio", c.Config.Labels[EtiquetaEjercicio], "puertos", puertos)
	return nil
}

// borrarSimulador reenvía el borrado y, si era el simulador y ya no está, quita su tabla.
func (s *Servidor) borrarSimulador(w http.ResponseWriter, r *http.Request, id string) error {
	et, _, err := s.etiquetasDe(r.Context(), id)
	if err != nil {
		return err
	}
	s.proxy.ServeHTTP(w, r)
	if et[EtiquetaSimulador] == "" || s.RedSimulador == nil {
		return nil
	}
	ctx := context.WithoutCancel(r.Context())
	if _, existe, err := s.etiquetasDe(ctx, id); err != nil || existe {
		return nil
	}
	if err := s.RedSimulador(ctx, nil, nil, nil); err != nil {
		slog.Warn("sd-motor: could not remove the simulator network rules", "err", err)
	}
	return nil
}
