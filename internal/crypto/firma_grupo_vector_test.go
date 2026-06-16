package crypto

import (
	"encoding/hex"
	"testing"
)

// Vector real generado por el cliente con la crate `seguridad` (frost-ed25519).
// Demuestra la compatibilidad entre lenguajes exigida por el Hito 1: una firma
// de grupo FROST(Ed25519) producida en Rust (dominio de Emilio) verifica
// correctamente con el validador Go (dominio de Joel), confirmando que el origen
// del fallo es comprobable sin revelar al firmante (SEC-10, SEC-16).
//
// Para regenerarlo: ver el procedimiento documentado por el equipo (test
// efímero que firma "fallo judicial 042/2026" y emite los tres campos en hex).
func TestVerificadorEd25519VectorFrostReal(t *testing.T) {
	clavePublica := decodificarHex(t, "9010746845d053df7b4cda5936bf38b89ebc265ce4987efc4c881e51bddfec8a")
	mensaje := decodificarHex(t, "66616c6c6f206a7564696369616c203034322f32303236")
	firma := decodificarHex(t, "b8c765d7223afe9ea762d918c9086760041783b14ce7264568dd1953063455dd5f44c01bcc784c4e432730b17b128e6176ac3385c1ab76500f14af5c91b7100f")

	if err := (VerificadorEd25519{}).Verificar(mensaje, firma, clavePublica); err != nil {
		t.Fatalf("la firma frost-ed25519 generada por el cliente debería verificar en Go: %v", err)
	}

	// El mensaje en claro debe coincidir con el documento esperado.
	if string(mensaje) != "fallo judicial 042/2026" {
		t.Fatalf("el mensaje del vector no coincide: %q", string(mensaje))
	}
}

func decodificarHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex inválido en el vector: %v", err)
	}
	return b
}
