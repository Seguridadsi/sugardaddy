# SPDX-License-Identifier: AGPL-3.0-only
# Appliance de Sugardaddy en las nubes (Azure, AWS): al entrar por SSH, qué se puede hacer. El estado
# está en carpetas solo de root: lo enseñan los comandos, con sudo.
# shellcheck shell=bash
if [[ $- == *i* && -r /etc/sugardaddy/appliance.env ]]; then
	case "$(sed -n 's/^PLATAFORMA=//p' /etc/sugardaddy/appliance.env)" in
		aws) _sd_nube=AWS ;;
		*) _sd_nube=Azure ;;
	esac
	echo
	echo "Sugardaddy Community on $_sd_nube"
	unset _sd_nube
	echo "  Status and sign-in details:  sudo sugardaddy-credenciales"
	echo "  Install (if not done yet):   sudo sugardaddy-instalar '<company name>'"
	echo
fi
