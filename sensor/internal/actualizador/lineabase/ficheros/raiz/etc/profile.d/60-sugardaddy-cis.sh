# SPDX-License-Identifier: AGPL-3.0-only
# Appliance de Sugardaddy: una sesión de shell que se queda sola se cierra a los
# 15 minutos (CIS 5.4.3.2). En el appliance no entra nadie; es para el día que el
# cliente encienda SSH con su propio user-data.
TMOUT=900
readonly TMOUT
export TMOUT
