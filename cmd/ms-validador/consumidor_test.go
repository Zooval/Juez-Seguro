package main

import (
	"errors"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/suspension"
)

type verifFalso struct{ err error }

func (v verifFalso) Verificar(_, _, _ []byte) error { return v.err }

func bytesDeSobre(t *testing.T) []byte {
	t.Helper()
	s := contracts.SobreFallo{
		Nonce:                "018f9b3e-0000-7000-8000-000000000099",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     []byte("doc"),
		FirmaGrupo:           []byte("firma"),
		ClavePublicaTribunal: []byte("k"),
	}
	b, err := s.Serializar()
	if err != nil {
		t.Fatalf("serializando: %v", err)
	}
	return b
}

func TestProcesarFalloEntranteValidoReenvia(t *testing.T) {
	reenviado := false
	err := procesarFalloEntrante(bytesDeSobre(t), verifFalso{nil}, []byte("k"), nil, func([]byte) error {
		reenviado = true
		return nil
	})
	if err != nil || !reenviado {
		t.Fatalf("un fallo válido debería reenviarse; err=%v reenviado=%v", err, reenviado)
	}
}

func TestProcesarFalloEntranteFirmaInvalidaSeDescarta(t *testing.T) {
	reenviado := false
	err := procesarFalloEntrante(bytesDeSobre(t), verifFalso{errors.New("mala")}, []byte("k"), nil, func([]byte) error {
		reenviado = true
		return nil
	})
	if err != nil {
		t.Fatalf("un fallo inválido se descarta sin error; err=%v", err)
	}
	if reenviado {
		t.Fatal("no debería reenviarse un fallo con firma inválida")
	}
}

// SEC-07: aunque la firma sea válida, un firmante suspendido se descarta.
func TestProcesarFalloEntranteFirmanteSuspendidoSeDescarta(t *testing.T) {
	susp := suspension.NuevoEnMemoria()
	susp.Suspender([]byte("k")) // misma clave que firma el sobre de prueba

	reenviado := false
	err := procesarFalloEntrante(bytesDeSobre(t), verifFalso{nil}, []byte("k"), susp, func([]byte) error {
		reenviado = true
		return nil
	})
	if err != nil {
		t.Fatalf("un firmante suspendido se descarta sin error; err=%v", err)
	}
	if reenviado {
		t.Fatal("no debería reenviarse un fallo de un firmante suspendido")
	}
}

func TestProcesarFalloEntranteJSONInvalido(t *testing.T) {
	if err := procesarFalloEntrante([]byte("{ no json"), verifFalso{nil}, nil, nil, func([]byte) error { return nil }); err != nil {
		t.Fatalf("un sobre ilegible se descarta sin error; err=%v", err)
	}
}
