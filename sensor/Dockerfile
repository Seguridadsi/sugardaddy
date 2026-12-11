# Sensor y actualizador del nodo: el mismo código, dos binarios. Se elige con
# BINARIO (así también lo puede construir az acr build, que no elige etapas):
#   docker build -f sensor/Dockerfile --build-arg BINARIO=sensor --build-arg VERSION=0.7.0 sensor
#   docker build -f sensor/Dockerfile --build-arg BINARIO=actualizador --build-arg VERSION=0.7.0 sensor

FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS construccion
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/sensor ./cmd/sensor \
	&& CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/actualizador ./cmd/actualizador

# Distroless: sin shell ni gestor de paquetes. La imagen es root por defecto
# porque de ella salen el actualizador y sd-motor, los únicos que hablan con el
# socket de Docker, y el acompañante de captura (NET_RAW). El sensor ya no: los
# compose lo arrancan como 65532 y sin el socket (docs/diseno/aislamiento-trampas.md).
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG BINARIO=sensor
COPY --from=construccion /out/${BINARIO} /app
# Root on purpose: the sensor drives the Docker engine and the host firewall.
# hadolint ignore=DL3002
USER 0
ENTRYPOINT ["/app"]
