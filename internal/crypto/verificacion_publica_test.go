package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestVerificarMembresiaPublicaValida(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generando clave del tribunal: %v", err)
	}
	documento := []byte(`{"caso":"042/2026","decision":"ha lugar"}`)
	firma := ed25519.Sign(priv, documento)

	recibo, err := VerificarMembresiaPublica(documento, firma, pub)
	if err != nil {
		t.Fatalf("un fallo legítimo debería verificarse públicamente: %v", err)
	}
	if recibo != HashDocumento(documento) {
		t.Fatal("el recibo debe ser el SHA-256 del documento")
	}
	var cero [32]byte
	if recibo == cero {
		t.Fatal("el recibo no debería ser cero para un fallo válido")
	}
}

func TestVerificarMembresiaPublicaRechazos(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otraPub, _, _ := ed25519.GenerateKey(rand.Reader)
	documento := []byte(`{"caso":"042/2026","decision":"ha lugar"}`)
	firma := ed25519.Sign(priv, documento)

	casos := []struct {
		nombre    string
		documento []byte
		firma     []byte
		clave     []byte
		esperar   error
	}{
		{"documento alterado", []byte(`{"caso":"042/2026","decision":"no ha lugar"}`), firma, pub, ErrFirmaInvalida},
		{"clave de otro tribunal", documento, firma, otraPub, ErrFirmaInvalida},
		{"clave de tamaño inválido", documento, firma, pub[:31], ErrClavePublicaTamano},
		{"firma de tamaño inválido", documento, firma[:63], pub, ErrFirmaTamano},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			recibo, err := VerificarMembresiaPublica(c.documento, c.firma, c.clave)
			if !errors.Is(err, c.esperar) {
				t.Fatalf("error = %v; se esperaba %v", err, c.esperar)
			}
			var cero [32]byte
			if recibo != cero {
				t.Fatal("ante una verificación fallida el recibo debe ser cero")
			}
		})
	}
}
