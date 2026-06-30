package main

import (
	"encoding/json"
	"net/http"
)

// Servidor expone la superficie HTTP del ms-auditoria. Hoy solo publica un
// chequeo de salud para orquestación; la base de auditoría NO se consulta por
// aquí: el acceso del auditor a los logs pasa por el gateway con control de rol
// (SEC-20), nunca directamente contra este servicio.
type Servidor struct{}

// NuevoServidor arma el servidor.
func NuevoServidor() *Servidor { return &Servidor{} }

// Rutas registra los endpoints del servicio.
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	return mux
}

func (s *Servidor) salud(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"estado": "ok"})
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}
