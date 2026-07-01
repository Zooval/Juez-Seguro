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

// Rutas registra los endpoints del servicio. Los GET de consulta pública llevan
// CORS abierto: exponen solo la vista pública (documento, prueba, hashes y clave
// pública del tribunal), sin identidad (SEC-12), para que el portal de consulta
// los lea desde el navegador.
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("POST /fallos", s.recibirFallo)
	mux.HandleFunc("GET /fallos", s.listarFallos)
	mux.HandleFunc("GET /fallos/{id}", s.consultarFallo)
	mux.HandleFunc("GET /clave-tribunal", s.claveTribunalPublica)
	mux.HandleFunc("GET /ledger/verificar", s.verificarLedger)
	mux.HandleFunc("GET /integridad", s.verificarIntegridad)
	return conCORS(mux)
}

// conCORS habilita el consumo del portal de consulta (otro origen) sobre los GET
// públicos. Solo se exponen datos públicos; no hay cookies ni credenciales.
func conCORS(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		siguiente.ServeHTTP(w, r)
	})
}

// resumenFallo es la vista pública de listado: sin identidad del emisor (SEC-12).
type resumenFallo struct {
	ID            string `json:"id"`
	Posicion      int64  `json:"posicion"`
	Expediente    string `json:"expediente"`
	Veredicto     string `json:"veredicto"`
	MarcaTemporal string `json:"marca_temporal,omitempty"`
}

// listarFallos devuelve la lista pública de sentencias del ledger (más recientes
// primero) para el portal de consulta. Extrae expediente y veredicto del
// documento; nunca expone identidad.
func (s *Servidor) listarFallos(w http.ResponseWriter, r *http.Request) {
	lista, err := s.repo.Listar(r.Context(), 100)
	if err != nil {
		responderError(w, http.StatusInternalServerError, "error listando los fallos")
		return
	}
	resumenes := make([]resumenFallo, 0, len(lista))
	for _, fa := range lista {
		res := resumenFallo{ID: fa.ID, Posicion: fa.Posicion}
		if sentencia, err := contracts.DeserializarSentenciaPenal(fa.DocumentoCifrado); err == nil {
			res.Expediente = sentencia.NumeroExpediente
			res.Veredicto = string(sentencia.Veredicto)
		}
		if marca, err := persistencia.TimestampDeUUIDv7(fa.ID); err == nil {
			res.MarcaTemporal = marca.UTC().Format(time.RFC3339Nano)
		}
		resumenes = append(resumenes, res)
	}
	responderJSON(w, http.StatusOK, resumenes)
}

// claveTribunalPublica expone la clave pública del tribunal (hex) para que el
// portal verifique las firmas de grupo en el navegador. Es información pública.
func (s *Servidor) claveTribunalPublica(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"clave_publica": hex.EncodeToString(s.claveTribunal)})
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

// verificarIntegridad ejecuta la verificación de integridad bajo demanda (SEC-22):
// recalcula el hash de cada documento y lo contrasta con el original, y comprueba
// la cadena. Devuelve un reporte de atestación con los fallos comprometidos (por
// su id, sin identidad del emisor). Si hay alguna anomalía responde 409 para que
// el consumidor la trate como incidente.
func (s *Servidor) verificarIntegridad(w http.ResponseWriter, r *http.Request) {
	rep, err := s.repo.VerificarIntegridad(r.Context())
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo verificar la integridad")
		return
	}
	comprometidos := make([]string, 0, len(rep.Comprometidos))
	for _, d := range rep.Comprometidos {
		comprometidos = append(comprometidos, d.ID)
	}
	cuerpo := map[string]any{
		"integro":        rep.Integro(),
		"revisados":      rep.Revisados,
		"cadena_integra": rep.CadenaIntegra,
		"comprometidos":  comprometidos,
	}
	codigo := http.StatusOK
	if !rep.Integro() {
		codigo = http.StatusConflict
	}
	responderJSON(w, codigo, cuerpo)
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func responderError(w http.ResponseWriter, codigo int, mensaje string) {
	responderJSON(w, codigo, map[string]string{"error": mensaje})
}
