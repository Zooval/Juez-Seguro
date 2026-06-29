package main

import (
	"encoding/hex"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
)

// Vector real de firma de umbral k-de-n (SEC-15): clave de grupo, documento y
// firma agregada producidos por una ceremonia DKG 3-de-2 con la crate
// `seguridad` (ver `cliente-magistrado/crates/seguridad/examples/vector_umbral.rs`
// y `crates/ceremonia-dkg`). Aquí se atraviesa TODO el camino real del validador
// (`procesarFalloEntrante` con el `VerificadorEd25519` de producción) para
// demostrar el corazón de SEC-15: la clave del tribunal pasa a ser la clave de
// grupo del DKG y el validador la acepta SIN cambio alguno.
const (
	claveGrupoUmbralHex = "93df90419d0c9ef40fd43201f9f99d4b3a42e9e6e8bbd50777d2858250b462a8"
	documentoUmbralHex  = "66616c6c6f206a7564696369616c203034322f32303236"
	firmaUmbralHex      = "08a7bdc711fc0f3477d9e225e9cffd9f777aaad79dfaaa6f08e61e90f15207063ff01d1e8284bb478d29174e3f0866f7f6767919a945fbdef010a809b2f0910e"
)

func desdeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex inválido: %v", err)
	}
	return b
}

// sobreUmbral arma un SobreFallo con la firma de umbral real y una marca de
// tiempo fresca (la firma cubre solo el documento, así que el instante no la
// altera y se respeta la ventana anti-replay).
func sobreUmbral(t *testing.T) []byte {
	t.Helper()
	s := contracts.SobreFallo{
		Nonce:                "019f13d5-38d1-7152-af79-9026af8f5879",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     desdeHex(t, documentoUmbralHex),
		FirmaGrupo:           desdeHex(t, firmaUmbralHex),
		ClavePublicaTribunal: desdeHex(t, claveGrupoUmbralHex),
	}
	b, err := s.Serializar()
	if err != nil {
		t.Fatalf("serializando: %v", err)
	}
	return b
}

// El validador de producción acepta y reenvía un fallo firmado por umbral
// cuando TRIBUNAL_CLAVE_PUBLICA es la clave de grupo del DKG.
func TestProcesarFalloUmbralRealReenviaSinTocarElValidador(t *testing.T) {
	claveTribunal := desdeHex(t, claveGrupoUmbralHex)
	reenviado := false
	err := procesarFalloEntrante(sobreUmbral(t), crypto.VerificadorEd25519{}, claveTribunal, nil, func([]byte) error {
		reenviado = true
		return nil
	})
	if err != nil || !reenviado {
		t.Fatalf("un fallo firmado por umbral debería reenviarse; err=%v reenviado=%v", err, reenviado)
	}
}

// SEC-17: si se altera un solo byte del documento, la firma de umbral deja de
// verificar y el fallo se descarta.
func TestProcesarFalloUmbralDocumentoAlteradoSeDescarta(t *testing.T) {
	claveTribunal := desdeHex(t, claveGrupoUmbralHex)
	s := contracts.SobreFallo{
		Nonce:                "019f13d5-38d1-7152-af79-9026af8f5879",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     append(desdeHex(t, documentoUmbralHex), '!'),
		FirmaGrupo:           desdeHex(t, firmaUmbralHex),
		ClavePublicaTribunal: desdeHex(t, claveGrupoUmbralHex),
	}
	datos, err := s.Serializar()
	if err != nil {
		t.Fatalf("serializando: %v", err)
	}
	reenviado := false
	if err := procesarFalloEntrante(datos, crypto.VerificadorEd25519{}, claveTribunal, nil, func([]byte) error {
		reenviado = true
		return nil
	}); err != nil {
		t.Fatalf("un sobre con firma inválida se descarta sin error: %v", err)
	}
	if reenviado {
		t.Fatal("no debería reenviarse un fallo con el documento alterado")
	}
}
