package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
)

type verificadorFalso struct {
	err error
}

func (v verificadorFalso) Verificar(_, _, _ []byte) error { return v.err }

func peticion(t *testing.T, srv *Servidor, ruta string, cuerpo any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if cuerpo != nil {
		_ = json.NewEncoder(&buf).Encode(cuerpo)
	}
	req := httptest.NewRequest(http.MethodPost, ruta, &buf)
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, req)
	return rec
}

func sobreValido() contracts.SobreFallo {
	return contracts.SobreFallo{
		Nonce:                "018f9b3e-0000-7000-8000-000000000020",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     []byte("documento"),
		FirmaGrupo:           []byte("firma"),
		ClavePublicaTribunal: []byte("clave"),
	}
}

func TestValidarFirmaValida(t *testing.T) {
	srv := NuevoServidor(verificadorFalso{err: nil}, []byte("clave-tribunal"))
	rec := peticion(t, srv, "/validar", sobreValido())
	if rec.Code != http.StatusOK {
		t.Fatalf("se esperaba 200, fue %d: %s", rec.Code, rec.Body)
	}
	var resp respuestaValidacion
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.Valido || resp.Recibo == "" {
		t.Fatalf("respuesta inesperada: %+v", resp)
	}
}

func TestValidarFirmaInvalida(t *testing.T) {
	srv := NuevoServidor(verificadorFalso{err: errVerif()}, []byte("clave-tribunal"))
	rec := peticion(t, srv, "/validar", sobreValido())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("se esperaba 401, fue %d", rec.Code)
	}
}

func TestVerificarIntegridadOkYAlterada(t *testing.T) {
	srv := NuevoServidor(verificadorFalso{}, nil)
	doc := []byte(`{"caso":"042/2026","decision":"ha lugar"}`)
	hash := crypto.HashDocumento(doc)

	// Documento intacto.
	rec := peticion(t, srv, "/verificar-integridad", peticionIntegridad{Documento: doc, HashEsperado: hex.EncodeToString(hash[:])})
	if rec.Code != http.StatusOK {
		t.Fatalf("documento intacto: se esperaba 200, fue %d", rec.Code)
	}
	// Un carácter cambiado.
	alterado := []byte(`{"caso":"042/2026","decision":"no ha lugar"}`)
	rec = peticion(t, srv, "/verificar-integridad", peticionIntegridad{Documento: alterado, HashEsperado: hex.EncodeToString(hash[:])})
	if rec.Code != http.StatusConflict {
		t.Fatalf("documento alterado: se esperaba 409, fue %d", rec.Code)
	}
}

// TestValidarConFirmaEd25519Real verifica el camino con criptografía real: una
// firma Ed25519 válida del tribunal se acepta; un documento alterado se rechaza.
func TestValidarConFirmaEd25519Real(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}
	srv := NuevoServidor(crypto.VerificadorEd25519{}, pub)

	documento := []byte("fallo judicial 042/2026")
	sobre := contracts.SobreFallo{
		Nonce:                "018f9b3e-0000-7000-8000-000000000021",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     documento,
		FirmaGrupo:           ed25519.Sign(priv, documento),
		ClavePublicaTribunal: pub,
	}
	if rec := peticion(t, srv, "/validar", sobre); rec.Code != http.StatusOK {
		t.Fatalf("firma real válida: se esperaba 200, fue %d: %s", rec.Code, rec.Body)
	}

	// Mismo sobre con el documento alterado: la firma ya no corresponde.
	sobre.DocumentoCifrado = []byte("fallo judicial 043/2026")
	if rec := peticion(t, srv, "/validar", sobre); rec.Code != http.StatusUnauthorized {
		t.Fatalf("documento alterado: se esperaba 401, fue %d", rec.Code)
	}
}

func errVerif() error { return &errFirma{} }

type errFirma struct{}

func (*errFirma) Error() string { return "firma inválida" }
