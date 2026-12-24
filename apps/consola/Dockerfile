# Consola del nodo. Se construye desde la raíz del repositorio:
#   docker build -f apps/consola/Dockerfile --build-arg VERSION=0.4.0 .
# Bases fijadas por digest, como las trampas.

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS construccion
WORKDIR /src
COPY package.json package-lock.json ./
COPY paquetes ./paquetes
COPY apps/consola/package.json apps/consola/
# Solo la consola y sus paquetes: el panel central no viaja en esta imagen.
RUN npm ci --workspace apps/consola --include-workspace-root --ignore-scripts --no-audit --no-fund
COPY apps/consola ./apps/consola
# Los mapas de fuentes llevan dentro el código original y nadie los usa al ejecutar.
RUN cd apps/consola && npx svelte-kit sync && npx vite build \
	&& find build -name '*.map' -delete \
	&& cd /src && npm prune --omit=dev --workspace apps/consola --include-workspace-root

# Geolocalización de IP: DB-IP Lite (CC BY 4.0, gratuita y redistribuible con
# atribución), la del mes en que se construye la versión. Viaja en la imagen
# para que el nodo no pregunte a nadie de dónde es una IP. La atribución sale
# en el pie de la consola (routes/+layout.svelte) cuando estas bases están.
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS geo
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# Fijadas por mes y por suma SHA-256 (herramientas/fijar-dbip.sh): sin la suma que
# coincide, la construcción falla en vez de meter una base que nadie ha mirado.
ARG DBIP_MES=2026-12
ARG DBIP_SHA256_country=377db6bea7629904eace4bfc84291d1bf9008bc05c71a1b24af2ffa37b10c521
ARG DBIP_SHA256_asn=40a9148609ed5ac359333ef25ded3c15d96ec81f5a54379e2b656c35f56fb83f
ARG DBIP_SHA256_city=2abbd3e236894e0ac2e4c618da9a9eb107409a9a672dc6cdb23537bb08882584
WORKDIR /geo
RUN set -e; for f in country asn; do \
		eval "sha=\$DBIP_SHA256_$f"; \
		wget -qO "dbip-$f-lite.mmdb.gz" "https://download.db-ip.com/free/dbip-$f-lite-$DBIP_MES.mmdb.gz"; \
		echo "$sha  dbip-$f-lite.mmdb.gz" | sha256sum -c -; \
		gunzip -c "dbip-$f-lite.mmdb.gz" > "dbip-$f-lite.mmdb"; \
		[ -s "dbip-$f-lite.mmdb" ]; \
	done
# Para el mapa de España: de DB-IP City Lite solo se queda la comunidad autónoma
# de cada rango español (espana.bin, unos 700 KB; la base entera pesa cientos de MB).
COPY apps/consola/scripts/geo-espana.mjs /tmp/
RUN set -e; \
	wget -qO city.csv.gz "https://download.db-ip.com/free/dbip-city-lite-$DBIP_MES.csv.gz"; \
	echo "$DBIP_SHA256_city  city.csv.gz" | sha256sum -c -; \
	gunzip -c city.csv.gz | awk -F, '$4=="ES"' | node /tmp/geo-espana.mjs espana.bin; \
	rm city.csv.gz; \
	[ -s espana.bin ]

# Del catálogo solo viajan los manifiestos y las plantillas de los ficheros cebo.
# El código de las trampas no entra en esta imagen. Se filtra en una etapa aparte
# porque un rm en la imagen final lo dejaría igualmente en una capa anterior.
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS catalogo
COPY modulos /modulos
RUN sh /modulos/catalogo-de-imagen.sh /modulos /catalogo

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
# Los paquetes de Alpine de la base, al día (openssl, zlib): la imagen oficial
# de Node tarda en rehacerse cuando Alpine saca un arreglo.
# Sin npm ni npx: la consola no los usa al ejecutarse y traen dependencias con
# CVE que la imagen oficial tarda en arreglar (cross-spawn, CVE-2026-137199).
RUN apk upgrade --no-cache \
	&& rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
ARG VERSION=0.0.0
# Mes de publicación (AAAA-MM) para la fecha de fin de soporte de Ajustes → Updates
# (docs/seguridad/politica-soporte.md §5). Vacío en un build sin publicar: no se enseña.
ARG PUBLICADA=
ENV NODE_ENV=production \
	SUGARDADDY_VERSION=$VERSION \
	SUGARDADDY_PUBLICADA=$PUBLICADA \
	SUGARDADDY_MODULOS=/app/modulos \
	GEO_DIR=/app/geo \
	BODY_SIZE_LIMIT=16M \
	PORT=3000
WORKDIR /app/apps/consola
COPY --from=construccion /src/node_modules /app/node_modules
COPY --from=construccion /src/apps/consola/build ./build
# Solo package.json de lo que va empaquetado en build/, para el SBOM (paquetes/estilo/empaquetados.js).
COPY --from=construccion /src/apps/consola/empaquetados ./empaquetados
COPY --from=construccion /src/apps/consola/package.json ./
COPY apps/consola/drizzle ./drizzle
COPY apps/consola/scripts/arrancar.mjs apps/consola/scripts/preparar-base.mjs apps/consola/scripts/destinos.mjs apps/consola/scripts/emergencia.mjs apps/consola/scripts/clave.mjs apps/consola/scripts/codigo-emergencia.mjs apps/consola/scripts/red.mjs apps/consola/scripts/auditoria.mjs apps/consola/scripts/verificar-auditoria.mjs ./scripts/
COPY --from=catalogo /catalogo /app/modulos
COPY --from=geo /geo /app/geo
# DB-IP no publica sumas: se comprueba que cada base es la que dice ser (tipo,
# fecha e IP conocidas) y sus huellas quedan en /app/geo/HUELLAS (SC-04).
COPY apps/consola/scripts/comprobar-geo.mjs /app/comprobar-geo.mjs
RUN node /app/comprobar-geo.mjs /app/geo && rm /app/comprobar-geo.mjs
# Las copias de artefactos (captura-almacen.ts) van a un volumen del nodo; la carpeta
# nace aquí a nombre de node para que el volumen, al crearse, la herede así.
RUN mkdir -p /datos/artefactos && chown node:node /datos/artefactos && chmod 0700 /datos/artefactos
# Sin root y sin nada más que escribir: el contenedor puede ir en solo lectura.
USER node
EXPOSE 3000
LABEL org.opencontainers.image.title="Sugardaddy console" org.opencontainers.image.version=$VERSION
CMD ["node", "scripts/arrancar.mjs"]
