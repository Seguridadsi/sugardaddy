# Imagen de la trampa de API de IA de Sugardaddy (H77). Código PROPIO de
# SeguridadSI: no hay ningún honeypot de IA con licencia válida que reutilizar
# (helix-honeypot es MIT pero es código de semanas con un solo autor, no guarda
# claves ni prompts y arrastra k8s y sumideros remotos). Escrito desde la
# documentación pública de la API de Ollama y de la API compatible con OpenAI.
# Sin dependencias de terceros: solo la biblioteca estándar de Go
# (BSD-3-Clause, Google). El binario es estático y la base final es scratch, así
# que la imagen solo contiene nuestro ejecutable y el aviso de licencia de Go,
# sin shell ni gestor de paquetes.
#
# La base de construcción es la MISMA imagen de Go que usa sensor/Dockerfile
# (mismo digest): no hay ninguna base nueva que auditar.
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS construccion
# Sin red al construir: no hay dependencias que bajar (go.mod no tiene ningún
# require) y la toolchain es la de la imagen; GOTOOLCHAIN=local impide que se
# descargue otra, y GOPROXY=off, que se busque nada por la red. Las pruebas
# corren aquí: si fallan, no hay imagen.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=mod
# Sin candado de licencia: es una trampa gratis de la Community (AGPL-3.0).
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN go vet ./... \
 && go test -count=1 ./... \
 && go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/iatrampa . \
 && mkdir -p /out/licencias \
 && cp "$(go env GOROOT)/LICENSE" /out/licencias/Go-LICENSE \
 && printf '%s\n' \
      'iatrampa (trampa de API de IA de Sugardaddy): código propio de SeguridadSI,' \
      'libre con la licencia AGPL-3.0 de Sugardaddy Community.' \
      'Escrito desde la documentación pública de la API de Ollama y de la API' \
      'compatible con OpenAI; no reutiliza ningún honeypot de IA de terceros.' \
      '' \
      "El binario es estático y lleva dentro la biblioteca estándar de Go ($(go env GOVERSION))," \
      'licencia BSD-3-Clause: Go-LICENSE en esta carpeta.' > /out/licencias/LEEME.txt \
 && chmod -R a+rX,go-w /out/licencias

FROM scratch
# scratch no tiene /etc/passwd, pero admite UID:GID numéricos: corre como nobody,
# nunca como root. El puerto interno (11434) es alto y no necesita privilegio.
USER 65534:65534
# GOMEMLIMIT hace que el recolector apriete antes del límite de memoria del
# contenedor (64 MiB del manifiesto): así un atacante no lo tumba por OOM
# aunque el host tenga swap. Es memoria en marcha, no un flag de compilación.
ENV GOMEMLIMIT=48MiB GOGC=50
COPY --from=construccion /out/iatrampa /iatrampa
COPY --from=construccion /out/licencias /licencias
EXPOSE 11434
LABEL org.opencontainers.image.title="Sugardaddy: trampa de API de IA (iatrampa)" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND BSD-3-Clause"
ENTRYPOINT ["/iatrampa"]
