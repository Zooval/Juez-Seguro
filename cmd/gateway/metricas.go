package main

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Observabilidad de aplicación (métricas Prometheus del gateway). Se instrumenta
// la capa HTTP: número de peticiones por método/ruta/código y su latencia. Las
// rutas del gateway son fijas (no llevan parámetros en el path), así que usar la
// ruta como etiqueta NO genera cardinalidad ilimitada.
//
// Las métricas se exponen en un LISTENER SEPARADO (no en el mux público), de
// modo que Caddy —que enruta /api/* al gateway— nunca las publica hacia
// Internet: solo Prometheus las raspa desde la red interna de observabilidad.

var (
	metricPeticiones = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_peticiones_total",
		Help: "Total de peticiones HTTP atendidas por el gateway, por método, ruta y código de estado.",
	}, []string{"metodo", "ruta", "codigo"})

	metricDuracion = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "gateway_duracion_segundos",
		Help:    "Duración de las peticiones HTTP del gateway, en segundos.",
		Buckets: prometheus.DefBuckets,
	}, []string{"ruta"})

	metricEnCurso = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateway_peticiones_en_curso",
		Help: "Peticiones que el gateway está atendiendo en este instante.",
	})
)

// conMetricas envuelve un handler registrando conteo, latencia y peticiones en
// curso. Es el envoltorio más externo (mide el tiempo total de la petición).
func conMetricas(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metricEnCurso.Inc()
		defer metricEnCurso.Dec()

		inicio := time.Now()
		capt := &capturaEstado{ResponseWriter: w, codigo: http.StatusOK}
		siguiente.ServeHTTP(capt, r)

		ruta := r.URL.Path
		metricPeticiones.WithLabelValues(r.Method, ruta, strconv.Itoa(capt.codigo)).Inc()
		metricDuracion.WithLabelValues(ruta).Observe(time.Since(inicio).Seconds())
	})
}

// capturaEstado intercepta el código de estado escrito por el handler para
// poder etiquetarlo en las métricas.
type capturaEstado struct {
	http.ResponseWriter
	codigo  int
	escrito bool
}

func (c *capturaEstado) WriteHeader(codigo int) {
	if !c.escrito {
		c.codigo = codigo
		c.escrito = true
	}
	c.ResponseWriter.WriteHeader(codigo)
}

func (c *capturaEstado) Write(b []byte) (int, error) {
	c.escrito = true // un Write sin WriteHeader implica 200 (ya es el valor por defecto)
	return c.ResponseWriter.Write(b)
}

// servidorMetricas construye un servidor HTTP APARTE que expone /metrics para
// Prometheus. No comparte mux con la API pública: Caddy no lo enruta.
func servidorMetricas(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}
