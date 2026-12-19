package actualizador

// La red del simulador de adversarios (cortafuegos.AplicarSimulador). No lo lanza el
// actualizador sino sd-motor, al arrancar y al borrar el simulador, con la imagen firmada del
// actualizador: es la que trae nft.

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/cortafuegos"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// NombreCortafuegosSimulador es el contenedor del auxiliar; su nombre hace de cerrojo.
const NombreCortafuegosSimulador = "sugardaddy-cortafuegos-simulador"

// ConfigCortafuegosSimulador: como el de SEN-5 (red del anfitrión, NET_ADMIN y NET_RAW), con
// los puertos de las trampas que puede llamar el simulador y el alcance aprobado (fase 4); sin
// puertos, quita la tabla.
func ConfigCortafuegosSimulador(imagen string, puertos []int, alcance []netip.Prefix) map[string]any {
	c := ConfigCortafuegos(imagen, cortafuegos.Pedido{})
	c["Cmd"] = []string{"cortafuegos-simulador"}
	if len(puertos) == 0 {
		c["Env"] = []string{"SIM_QUITAR=1"}
	} else {
		ps := make([]string, len(puertos))
		for i, p := range puertos {
			ps[i] = strconv.Itoa(p)
		}
		as := make([]string, len(alcance))
		for i, a := range alcance {
			as[i] = a.String()
		}
		c["Env"] = []string{"SIM_PUERTOS=" + strings.Join(ps, ","), "SIM_ALCANCE=" + strings.Join(as, ",")}
	}
	c["Labels"] = map[string]string{"sugardaddy.auxiliar": "cortafuegos-simulador"}
	return c
}

// CortafuegosSimulador corre el auxiliar y espera su resultado.
func CortafuegosSimulador(ctx context.Context, d *docker.Cliente, imagen string, puertos []int, alcance []netip.Prefix) cortafuegos.Resultado {
	codigo, salida, err := ejecutarUnInstante(ctx, d, NombreCortafuegosSimulador, ConfigCortafuegosSimulador(imagen, puertos, alcance), 2*time.Minute)
	if err != nil {
		return cortafuegos.Resultado{Estado: cortafuegos.ConError, Detalle: "simulator firewall helper: " + err.Error()}
	}
	return LeerResultadoCortafuegos(salida, codigo)
}
