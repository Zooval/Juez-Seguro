package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/domain"
	"juezseguro/core/internal/persistencia"
)

// Servidor expone el ledger de fallos por HTTP. Sus dependencias son interfaces:
// el repositorio (memoria o PostgreSQL) y el verificador de firma de grupo. Este
// último es PROVISIONAL: hoy verifica una firma Ed25519 (SEC-10); cuando llegue
// SEC-15 (firma de umbral / DKG) se sustituye la implementación detrás de la
// misma interfaz, sin tocar el servicio.
type Servidor struct {
	repo          persistencia.RepositorioFallos
	verificador   crypto.VerificadorFirmaGrupo
	claveTribunal []byte
}

// NuevoServidor arma el servidor con sus dependencias.
func NuevoServidor(repo persistencia.RepositorioFallos, verificador crypto.VerificadorFirmaGrupo, claveTribunal []byte) *Servidor {
	return &Servidor{repo: repo, verificador: verificador, claveTribunal: claveTribunal}
}

// Rutas registra los endpoints del servicio.
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("POST /fallos", s.recibirFallo)
	mux.HandleFunc("GET /fallos/{id}", s.consultarFallo)
	mux.HandleFunc("GET /ledger/verificar", s.verificarLedger)
	return mux
}

func (s *Servidor) salud(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"estado": "ok"})
}

// recibirFallo valida el sobre, verifica la firma de grupo contra la clave del
// tribunal (no la del sobre) y, si es legítima, la persiste como nuevo bloque del
// ledger.
func (s *Servidor) recibirFallo(w http.ResponseWriter, r *http.Request) {
	var sobre contracts.SobreFallo
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&sobre); err != nil {
		responderError(w, http.StatusBadRequest, "sobre inválido")
		return
	}
	if err := sobre.Validar(time.Now()); err != nil {
		responderError(w, http.StatusBadRequest, err.Error())
		return
	}
	// La firma se verifica contra la clave pública del tribunal configurada en el
	// servidor, nunca la que venga en el sobre.
	if err := s.verificador.Verificar(sobre.DocumentoCifrado, sobre.FirmaGrupo, s.claveTribunal); err != nil {
		responderError(w, http.StatusUnauthorized, "firma de grupo inválida")
		return
	}

	fallo := domain.Fallo{
		ID:               sobre.Nonce,
		DocumentoCifrado: sobre.DocumentoCifrado,
		PruebaFirmaGrupo: sobre.FirmaGrupo,
	}
	if err := s.repo.Guardar(r.Context(), fallo); err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo almacenar el fallo")
		return
	}
	responderJSON(w, http.StatusCreated, map[string]string{"id": fallo.ID, "estado": "almacenado"})
}

// consultarFallo devuelve la vista pública del fallo: documento, prueba, hashes y
// marca de tiempo confiable (UUIDv7) — sin identidad del emisor.
func (s *Servidor) consultarFallo(w http.ResponseWriter, r *http.Request) {
	fa, err := s.repo.ObtenerPorID(r.Context(), r.PathValue("id"))
	if errors.Is(err, persistencia.ErrFalloNoEncontrado) {
		responderError(w, http.StatusNotFound, "fallo no encontrado")
		return
	}
	if err != nil {
		responderError(w, http.StatusInternalServerError, "error consultando el fallo")
		return
	}

	respuesta := map[string]any{
		"id":             fa.ID,
		"documento":      fa.DocumentoCifrado,
		"prueba":         fa.PruebaFirmaGrupo,
		"hash_documento": hex.EncodeToString(fa.HashDocumento[:]),
		"hash_bloque":    hex.EncodeToString(fa.HashBloque[:]),
		"posicion":       fa.Posicion,
	}
	if marca, err := persistencia.TimestampDeUUIDv7(fa.ID); err == nil {
		respuesta["marca_temporal"] = marca.UTC().Format(time.RFC3339Nano)
	}
	responderJSON(w, http.StatusOK, respuesta)
}

// verificarLedger comprueba la continuidad criptográfica de toda la cadena.
func (s *Servidor) verificarLedger(w http.ResponseWriter, r *http.Request) {
	if err := s.repo.VerificarLedger(r.Context()); err != nil {
		responderError(w, http.StatusConflict, "la cadena del ledger fue comprometida")
		return
	}
	responderJSON(w, http.StatusOK, map[string]string{"ledger": "íntegro"})
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func responderError(w http.ResponseWriter, codigo int, mensaje string) {
	responderJSON(w, codigo, map[string]string{"error": mensaje})
}
