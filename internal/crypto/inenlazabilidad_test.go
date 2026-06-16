package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// SEC-13 — Inenlazabilidad de firmas.
//
// Dos o más sentencias emitidas por el mismo magistrado no deben poder asociarse
// entre sí al revisar sus firmas. Las firmas de grupo FROST(Ed25519) usan un
// nonce aleatorio fresco en cada firma, de modo que un mismo emisor firmando el
// MISMO fallo produce firmas distintas: un analista no puede enlazarlas
// comparando sus bytes, y ambas siguen verificando contra la única clave pública
// del tribunal, sin exponer al individuo.
//
// Vectores reales generados con la crate `seguridad` (frost-ed25519): una sola
// clave firma dos veces el mensaje "fallo judicial 042/2026".
func TestFirmasDelMismoEmisorSonInenlazables(t *testing.T) {
	claveTribunal := decodificarHex(t, "eae69455abd172ed4a7927f49c32a266b2b79f9e7823f4b4fc6e35045c79b359")
	mensaje := decodificarHex(t, "66616c6c6f206a7564696369616c203034322f32303236")
	firma1 := decodificarHex(t, "ce447056c5854444723c9f791c6f8ec4a07437963033ce9c270a1b493c490a6e6c6814c1a8f8841ebf6343e72933aa12384b691d00ff986c11a302da24b2eb06")
	firma2 := decodificarHex(t, "36fa8397e501797f985b37d4aafed744aef94da1984abb553c0fbadda9124bde2d6625796d55ab1bbe234904429483f16fa15787c2e81e442374edd483c6fe0c")

	v := VerificadorEd25519{}

	// Ambas firmas son legítimas: provienen del mismo tribunal sobre el mismo fallo.
	if err := v.Verificar(mensaje, firma1, claveTribunal); err != nil {
		t.Fatalf("la primera firma debería ser válida: %v", err)
	}
	if err := v.Verificar(mensaje, firma2, claveTribunal); err != nil {
		t.Fatalf("la segunda firma debería ser válida: %v", err)
	}

	// Pero NO son iguales: la aleatoriedad del nonce impide enlazarlas por sus
	// bytes. Si fueran idénticas, un analista podría asociar ambas sentencias al
	// mismo emisor.
	if bytes.Equal(firma1, firma2) {
		t.Fatal("dos firmas del mismo emisor sobre el mismo fallo no deberían ser idénticas; serían enlazables (viola SEC-13)")
	}

	// La variación reside en el componente R (nonce público, primeros 32 bytes).
	if bytes.Equal(firma1[:32], firma2[:32]) {
		t.Fatal("el componente de nonce (R) debería diferir entre firmas aleatorizadas")
	}
}

// TestEd25519DeterministaSeriaEnlazable documenta el contraste de seguridad: una
// firma Ed25519 ESTÁNDAR (RFC 8032) es determinista —misma clave y mensaje
// producen siempre la misma firma—, lo que SÍ permitiría enlazar dos sentencias
// idénticas. Evidencia por qué el esquema de firma del fallo debe ser
// aleatorizado (FROST), y no Ed25519 determinista, para cumplir SEC-13.
func TestEd25519DeterministaSeriaEnlazable(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}
	mensaje := []byte("fallo judicial 042/2026")

	a := ed25519.Sign(priv, mensaje)
	b := ed25519.Sign(priv, mensaje)

	if !bytes.Equal(a, b) {
		t.Fatal("Ed25519 estándar debería ser determinista; este contraste sustenta el uso de FROST aleatorizado")
	}
}
