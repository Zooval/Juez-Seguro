package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/suspension"
)

// Servidor es el microservicio validador: comprueba la integridad del documento
// (SEC-17) y verifica la firma de grupo contra la clave pública del tribunal
// (SEC-10/16), demostrando origen legítimo sin revelar al individuo. La
// verificación está detrás de la interfaz `VerificadorFirmaGrupo`: hoy es
// Ed25519 (provisional); SEC-15 (umbral/DKG) sustituye la implementación sin
// tocar el servicio.
type Servidor struct {
	verificador   crypto.VerificadorFirmaGrupo
	claveTribunal []byte
	suspendidos   suspension.Registro // opcional; nil = ninguna clave suspendida
}

// NuevoServidor arma el validador con su verificador y la clave del tribunal.
func NuevoServidor(verificador crypto.VerificadorFirmaGrupo, claveTribunal []byte) *Servidor {
	return &Servidor{verificador: verificador, claveTribunal: claveTribunal}
}

// ConSuspensiones habilita el rechazo de fallos firmados por una clave suspendida
// (SEC-07): aunque la firma sea válida, si el firmante está suspendido se rechaza.
func (s *Servidor) ConSuspensiones(r suspension.Registro) *Servidor {
	s.suspendidos = r
	return s
}

// Rutas registra los endpoints.
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("POST /validar", s.validar)
	mux.HandleFunc("POST /verificar-integridad", s.verificarIntegridad)
	return mux
}

func (s *Servidor) salud(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"estado": "ok"})
}

type respuestaValidacion struct {
	Valido bool   `json:"valido"`
	Recibo string `json:"recibo,omitempty"` // hash del documento (prueba de inclusión)
	Motivo string `json:"motivo,omitempty"`
}

// validar verifica un fallo firmado: estructura + ventana anti-replay, y firma de
// grupo contra la clave del tribunal. Devuelve un recibo (hash) si es válido.
func (s *Servidor) validar(w http.ResponseWriter, r *http.Request) {
	var sobre contracts.SobreFallo
	if err := decodificar(w, r, &sobre); err != nil {
		responderJSON(w, http.StatusBadRequest, respuestaValidacion{Valido: false, Motivo: "sobre inválido"})
		return
	}
	if err := sobre.Validar(time.Now()); err != nil {
		responderJSON(w, http.StatusBadRequest, respuestaValidacion{Valido: false, Motivo: err.Error()})
		return
	}
	if err := s.verificador.Verificar(sobre.DocumentoCifrado, sobre.FirmaGrupo, s.claveTribunal); err != nil {
		responderJSON(w, http.StatusUnauthorized, respuestaValidacion{Valido: false, Motivo: "firma de grupo inválida"})
		return
	}
	// SEC-07: aunque la firma sea válida, un firmante suspendido se rechaza.
	if s.suspendidos != nil && s.suspendidos.EstaSuspendida(sobre.ClavePublicaTribunal) {
		responderJSON(w, http.StatusForbidden, respuestaValidacion{Valido: false, Motivo: "firmante suspendido"})
		return
	}
	recibo := crypto.HashDocumento(sobre.DocumentoCifrado)
	responderJSON(w, http.StatusOK, respuestaValidacion{Valido: true, Recibo: hex.EncodeToString(recibo[:])})
}

type peticionIntegridad struct {
	Documento    []byte `json:"documento"`     // base64
	HashEsperado string `json:"hash_esperado"` // hex
}

// verificarIntegridad comprueba que un documento no fue alterado respecto del
// hash esperado (SEC-17): un solo carácter distinto y la verificación falla.
func (s *Servidor) verificarIntegridad(w http.ResponseWriter, r *http.Request) {
	var pet peticionIntegridad
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	hashEsperado, err := hex.DecodeString(pet.HashEsperado)
	if err != nil {
		responderError(w, http.StatusBadRequest, "hash esperado inválido")
		return
	}
	if err := crypto.VerificarIntegridadDesdeBytes(pet.Documento, hashEsperado); err != nil {
		responderJSON(w, http.StatusConflict, map[string]any{"integro": false, "motivo": err.Error()})
		return
	}
	responderJSON(w, http.StatusOK, map[string]bool{"integro": true})
}

func decodificar(w http.ResponseWriter, r *http.Request, destino any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(destino)
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func responderError(w http.ResponseWriter, codigo int, mensaje string) {
	responderJSON(w, codigo, map[string]string{"error": mensaje})
}
