package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestConMetricasRegistraYExpone comprueba que el envoltorio cuenta la petición
// con su código y que el endpoint /metrics la publica en formato Prometheus.
func TestConMetricasRegistraYExpone(t *testing.T) {
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot) // 418, código distintivo para la aserción
		_, _ = w.Write([]byte("ok"))
	})
	instrumentado := conMetricas(base)

	rec := httptest.NewRecorder()
	instrumentado.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ruta-de-prueba", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("el envoltorio debe respetar el código del handler; dio %d", rec.Code)
	}

	// El endpoint /metrics debe exponer el contador con la etiqueta del código.
	m := servidorMetricas(":0")
	recM := httptest.NewRecorder()
	m.Handler.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	cuerpo := recM.Body.String()
	if !strings.Contains(cuerpo, "gateway_peticiones_total") {
		t.Fatal("/metrics debe exponer gateway_peticiones_total")
	}
	if !strings.Contains(cuerpo, `codigo="418"`) || !strings.Contains(cuerpo, `ruta="/ruta-de-prueba"`) {
		t.Fatalf("la métrica debe llevar la etiqueta de código y ruta; cuerpo:\n%s", cuerpo)
	}
	if !strings.Contains(cuerpo, "gateway_duracion_segundos_bucket") {
		t.Fatal("/metrics debe exponer el histograma de latencia")
	}
}
