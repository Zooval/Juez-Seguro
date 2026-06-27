# syntax=docker/dockerfile:1
#
# Imagen de los microservicios Go del backend (gateway, ms-validador,
# ms-persistencia). Multi-stage parametrizada por ARG SERVICIO:
#   docker build --build-arg SERVICIO=gateway .
#
# Compila estático (CGO desactivado: pgx y nats.go son Go puro) y publica en una
# imagen distroless mínima —sin shell ni gestor de paquetes— ejecutando como
# usuario no root, para minimizar la superficie de ataque del contenedor.
ARG GO_IMAGE=golang:1.26-alpine

FROM ${GO_IMAGE} AS build
WORKDIR /src
# Capa de dependencias cacheable: primero los manifiestos del módulo.
COPY go.mod go.sum ./
RUN go mod download
# Fuentes del backend (solo lo necesario para compilar los binarios).
COPY cmd ./cmd
COPY internal ./internal
ARG SERVICIO
RUN test -n "${SERVICIO}" || (echo "Falta --build-arg SERVICIO" >&2; exit 1)
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
        -o /bin/servicio "./cmd/${SERVICIO}"

FROM gcr.io/distroless/static-debian12:nonroot
# Binario estático del microservicio; la config llega por variables de entorno y
# los certificados mTLS se montan como volumen de solo lectura en tiempo de ejecución.
COPY --from=build /bin/servicio /servicio
USER nonroot:nonroot
ENTRYPOINT ["/servicio"]
