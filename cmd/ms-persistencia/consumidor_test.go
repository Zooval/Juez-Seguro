package main

import (
	"context"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/persistencia"
)

func bytesDeSobre(t *testing.T, id string) []byte {
	t.Helper()
	s := contracts.SobreFallo{
		Nonce:                id,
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

func TestProcesarFalloValidadoGuarda(t *testing.T) {
	repo := persistencia.NuevoRepositorioMemoria(time.Now)
	if err := procesarFalloValidado(context.Background(), bytesDeSobre(t, "018f9b3e-0000-7000-8000-0000000000a1"), repo); err != nil {
		t.Fatalf("debería guardar: %v", err)
	}
	if _, err := repo.ObtenerPorID(context.Background(), "018f9b3e-0000-7000-8000-0000000000a1"); err != nil {
		t.Fatalf("el fallo debería estar persistido: %v", err)
	}
}

func TestProcesarFalloValidadoJSONInvalido(t *testing.T) {
	repo := persistencia.NuevoRepositorioMemoria(time.Now)
	if err := procesarFalloValidado(context.Background(), []byte("{ no json"), repo); err != nil {
		t.Fatalf("un sobre ilegible se descarta sin error: %v", err)
	}
}
