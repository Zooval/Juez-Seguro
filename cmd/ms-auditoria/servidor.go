package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"juezseguro/core/internal/persistencia"
)

// Servidor expone la superficie HTTP del ms-auditoria. Publica el chequeo de
// salud y la vista PSEUDÓNIMA del registro de auditoría para el auditor (SEC-19):
// referencia pseudónima verificable + metadatos, NUNCA la identidad real ni el
// criptograma de revelación. Es un servicio interno (sin puerto publicado en
// docker-compose): en producción se accede tras el control de rol auditor del
// gateway (SEC-20). La revelación k-de-n vive en la ceremonia de auditores
// (Rust), no aquí: el backend no puede descifrar identidad alguna.
type Servidor struct {
	repo persistencia.RepositorioAuditoria
}

// NuevoServidor arma el servidor con el repositorio de auditoría.
func NuevoServidor(repo persistencia.RepositorioAuditoria) *Servidor {
	return &Servidor{repo: repo}
}

// Rutas registra los endpoints del servicio.
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("GET /eventos", s.listarEventos)
	return mux
}

func (s *Servidor) salud(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"estado": "ok"})
}

// eventoPseudonimo es la vista que ve el auditor: referencia pseudónima
// verificable (SEC-19) y metadatos del evento. Deliberadamente NO incluye el
// campo `cifrado_identidad` ni ninguna identidad real: la identidad tras el
// pseudónimo solo puede revelarse con el quórum k-de-n de auditores.
type eventoPseudonimo struct {
	Referencia    string `json:"referencia"`
	OcurridoEn    string `json:"ocurrido_en"`
	HashDocumento string `json:"hash_documento"`
	Resultado     string `json:"resultado"`
	Pseudonimo    string `json:"pseudonimo"`
}

// listarEventos devuelve la vista pseudónima de los eventos de auditoría más
// recientes. Nunca expone identidad ni el criptograma de revelación.
func (s *Servidor) listarEventos(w http.ResponseWriter, r *http.Request) {
	eventos, err := s.repo.Listar(r.Context(), 100)
	if err != nil {
		responderError(w, http.StatusInternalServerError, "error consultando el registro de auditoría")
		return
	}
	vista := make([]eventoPseudonimo, 0, len(eventos))
	for _, e := range eventos {
		vista = append(vista, eventoPseudonimo{
			Referencia:    e.Referencia,
			OcurridoEn:    e.OcurridoEn.UTC().Format(time.RFC3339Nano),
			HashDocumento: hex.EncodeToString(e.HashDocumento[:]),
			Resultado:     string(e.Resultado),
			Pseudonimo:    e.PseudonimoEmisor,
		})
	}
	responderJSON(w, http.StatusOK, vista)
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func responderError(w http.ResponseWriter, codigo int, mensaje string) {
	responderJSON(w, codigo, map[string]string{"error": mensaje})
}
