package crypto

import "testing"

// Vector real de FIRMA DE UMBRAL k-de-n (SEC-15) generado por el cliente con la
// crate `seguridad`: una ceremonia DKG 3-de-2 produjo una clave de grupo y dos
// custodios (de tres) firmaron el mensaje de forma colaborativa con FROST. La
// firma agregada resultante es —por diseño de FROST(Ed25519)— una firma Ed25519
// estándar (RFC 8032).
//
// Este test demuestra el corazón de SEC-15: el validador (dominio de Joel) NO
// cambia. Sigue verificando con `VerificadorEd25519` (que usa `crypto/ed25519`
// de la stdlib) contra la clave de grupo, exactamente igual que con la firma
// provisional de una sola llave. La diferencia es que ahora la clave es
// distribuida y la firma exigió el quórum de k custodios, sin que ninguno
// poseyera la clave completa y sin revelar qué subconjunto firmó (SEC-16).
//
// Para regenerarlo: `cargo run --example vector_umbral` en
// `cliente-magistrado/crates/seguridad`.
func TestVerificadorEd25519VectorUmbralFrostReal(t *testing.T) {
	claveGrupo := decodificarHex(t, "93df90419d0c9ef40fd43201f9f99d4b3a42e9e6e8bbd50777d2858250b462a8")
	mensaje := decodificarHex(t, "66616c6c6f206a7564696369616c203034322f32303236")
	firma := decodificarHex(t, "08a7bdc711fc0f3477d9e225e9cffd9f777aaad79dfaaa6f08e61e90f15207063ff01d1e8284bb478d29174e3f0866f7f6767919a945fbdef010a809b2f0910e")

	// El validador acepta la firma de umbral SIN modificación alguna.
	if err := (VerificadorEd25519{}).Verificar(mensaje, firma, claveGrupo); err != nil {
		t.Fatalf("el validador debería aceptar la firma de umbral k-de-n sin cambios: %v", err)
	}

	if string(mensaje) != "fallo judicial 042/2026" {
		t.Fatalf("el mensaje del vector no coincide: %q", string(mensaje))
	}

	// SEC-17: alterar un solo byte del mensaje debe invalidar la firma de grupo.
	mensajeAlterado := make([]byte, len(mensaje))
	copy(mensajeAlterado, mensaje)
	mensajeAlterado[0] ^= 0x01
	if err := (VerificadorEd25519{}).Verificar(mensajeAlterado, firma, claveGrupo); err == nil {
		t.Fatal("alterar el mensaje debería invalidar la firma de umbral")
	}
}
