package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"juezseguro/core/internal/domain"
	"juezseguro/core/internal/persistencia"
)

func TestSalud(t *testing.T) {
	srv := NuevoServidor(persistencia.NuevoRepositorioAuditoriaMemoria(nil))
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/salud", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /salud = %d; se esperaba 200", rec.Code)
	}
}

// TestListarEventosNoFiltraIdentidad es la garantía de SEC-19 en la superficie
// HTTP: la vista del auditor muestra el pseudónimo verificable pero NUNCA la
// identidad cifrada (el material de revelación) ni ninguna identidad real.
func TestListarEventosNoFiltraIdentidad(t *testing.T) {
	repo := persistencia.NuevoRepositorioAuditoriaMemoria(nil)

	// Evento con identidad cifrada: un patrón reconocible que NO debe aparecer.
	secreto := bytes.Repeat([]byte{0xC0, 0xFF, 0xEE, 0x42}, 20) // ≥ C1||nonce
	var hash [32]byte
	hash[0] = 0x9A
	reg := domain.RegistroAuditoria{
		OcurridoEn:       time.Unix(1700000000, 0).UTC(),
		HashDocumento:    hash,
		Resultado:        domain.ValidacionAceptada,
		PseudonimoEmisor: domain.PseudonimoVerificable(secreto, []byte("clave-grupo")),
		CifradoIdentidad: secreto,
	}
	if err := repo.Registrar(context.Background(), "ref-1", reg); err != nil {
		t.Fatalf("registrando evento: %v", err)
	}

	srv := NuevoServidor(repo)
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/eventos", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /eventos = %d; se esperaba 200", rec.Code)
	}
	cuerpo := rec.Body.Bytes()

	// El criptograma de revelación NO aparece en la respuesta, ni crudo ni en b64.
	if bytes.Contains(cuerpo, secreto) {
		t.Fatal("la vista del auditor filtró el criptograma de identidad (crudo)")
	}
	secretoB64, _ := json.Marshal(secreto) // así lo serializaría encoding/json si estuviera expuesto
	if bytes.Contains(cuerpo, bytes.Trim(secretoB64, `"`)) {
		t.Fatal("la vista del auditor filtró el criptograma de identidad (base64)")
	}
	// La respuesta tampoco debe traer una clave/campo de identidad cifrada.
	if bytes.Contains(bytes.ToLower(cuerpo), []byte("cifrado_identidad")) {
		t.Fatal("la vista del auditor expone el campo cifrado_identidad")
	}

	// Sí debe mostrar el pseudónimo verificable.
	var vista []map[string]any
	if err := json.Unmarshal(cuerpo, &vista); err != nil {
		t.Fatalf("respuesta no es JSON válido: %v", err)
	}
	if len(vista) != 1 {
		t.Fatalf("se esperaba 1 evento en la vista, hay %d", len(vista))
	}
	if vista[0]["pseudonimo"] != reg.PseudonimoEmisor {
		t.Fatalf("pseudónimo en la vista = %v; se esperaba %q", vista[0]["pseudonimo"], reg.PseudonimoEmisor)
	}
}
