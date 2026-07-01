package main

import (
	"context"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/domain"
	"juezseguro/core/internal/persistencia"
)

func sobreDePrueba(t *testing.T) (contracts.SobreFallo, []byte) {
	t.Helper()
	nonce, err := persistencia.GenerarUUIDv7()
	if err != nil {
		t.Fatalf("generando UUIDv7: %v", err)
	}
	sobre := contracts.SobreFallo{
		Nonce:                nonce,
		EmitidoEn:            time.Now().UTC(),
		DocumentoCifrado:     []byte("documento-de-sentencia"),
		FirmaGrupo:           []byte("firma-de-grupo"),
		ClavePublicaTribunal: []byte{0x01, 0x02, 0x03, 0x04},
	}
	datos, err := sobre.Serializar()
	if err != nil {
		t.Fatalf("serializando sobre: %v", err)
	}
	return sobre, datos
}

func TestProcesarFalloValidadoGeneraEventoAislado(t *testing.T) {
	sobre, datos := sobreDePrueba(t)
	repo := persistencia.NuevoRepositorioAuditoriaMemoria(nil)

	if err := procesarFalloValidado(context.Background(), datos, repo); err != nil {
		t.Fatalf("procesando fallo validado: %v", err)
	}

	lista, err := repo.Listar(context.Background(), 10)
	if err != nil {
		t.Fatalf("listando eventos: %v", err)
	}
	if len(lista) != 1 {
		t.Fatalf("se esperaba 1 evento, hay %d", len(lista))
	}
	ev := lista[0]

	if ev.Referencia != sobre.Nonce {
		t.Fatalf("referencia = %q; se esperaba %q", ev.Referencia, sobre.Nonce)
	}
	if ev.Resultado != domain.ValidacionAceptada {
		t.Fatalf("resultado = %q; se esperaba ACEPTADA", ev.Resultado)
	}
	if ev.HashDocumento != crypto.HashDocumento(sobre.DocumentoCifrado) {
		t.Fatal("el hash del documento no coincide con el del sobre")
	}
	if ev.PseudonimoEmisor != domain.PseudonimoDesdeClave(sobre.ClavePublicaTribunal) {
		t.Fatalf("pseudónimo = %q; no coincide con el derivado de la clave", ev.PseudonimoEmisor)
	}
	// SEC-18: el evento NO contiene la firma ni ninguna identidad real, solo el
	// hash, el resultado, la marca de tiempo y la referencia pseudónima.
	marcaUUID, err := persistencia.TimestampDeUUIDv7(sobre.Nonce)
	if err != nil {
		t.Fatalf("extrayendo sello del UUIDv7: %v", err)
	}
	if !ev.OcurridoEn.Equal(marcaUUID) {
		t.Fatalf("OcurridoEn = %v; se esperaba el sello del UUIDv7 %v", ev.OcurridoEn, marcaUUID)
	}
}

func TestProcesarFalloValidadoConIdentidadCifrada(t *testing.T) {
	sobre, _ := sobreDePrueba(t)
	// C1(32)||nonce(24)||AEAD: un cifrado de identidad estructuralmente válido.
	c1 := make([]byte, 32)
	for i := range c1 {
		c1[i] = byte(0xE0 + i)
	}
	sobre.CifradoIdentidad = append(append([]byte{}, c1...), make([]byte, 24+16)...)
	datos, err := sobre.Serializar()
	if err != nil {
		t.Fatalf("serializando sobre con identidad cifrada: %v", err)
	}

	repo := persistencia.NuevoRepositorioAuditoriaMemoria(nil)
	if err := procesarFalloValidado(context.Background(), datos, repo); err != nil {
		t.Fatalf("procesando fallo con identidad cifrada: %v", err)
	}
	lista, _ := repo.Listar(context.Background(), 10)
	if len(lista) != 1 {
		t.Fatalf("se esperaba 1 evento, hay %d", len(lista))
	}
	ev := lista[0]

	// Pseudónimo por-emisor verificable: anclado a C1, distinto del del tribunal.
	if want := domain.PseudonimoVerificable(sobre.CifradoIdentidad, sobre.ClavePublicaTribunal); ev.PseudonimoEmisor != want {
		t.Fatalf("pseudónimo = %q; se esperaba el verificable %q", ev.PseudonimoEmisor, want)
	}
	if ev.PseudonimoEmisor == domain.PseudonimoDesdeClave(sobre.ClavePublicaTribunal) {
		t.Fatal("con identidad cifrada el pseudónimo no debe ser el del tribunal")
	}
	// El criptograma se conserva íntegro para la revelación k-de-n.
	if string(ev.CifradoIdentidad) != string(sobre.CifradoIdentidad) {
		t.Fatal("no se conservó la identidad cifrada para la revelación")
	}
}

func TestProcesarFalloValidadoEsIdempotente(t *testing.T) {
	_, datos := sobreDePrueba(t)
	repo := persistencia.NuevoRepositorioAuditoriaMemoria(nil)

	for i := 0; i < 2; i++ {
		if err := procesarFalloValidado(context.Background(), datos, repo); err != nil {
			t.Fatalf("procesando (intento %d): %v", i, err)
		}
	}
	lista, _ := repo.Listar(context.Background(), 10)
	if len(lista) != 1 {
		t.Fatalf("la redentrega no debe duplicar eventos: hay %d", len(lista))
	}
}

func TestProcesarFalloValidadoSobreIlegibleSeDescarta(t *testing.T) {
	repo := persistencia.NuevoRepositorioAuditoriaMemoria(nil)
	if err := procesarFalloValidado(context.Background(), []byte("{no-json"), repo); err != nil {
		t.Fatalf("un sobre ilegible debe descartarse sin error: %v", err)
	}
	lista, _ := repo.Listar(context.Background(), 10)
	if len(lista) != 0 {
		t.Fatalf("no debió registrarse evento alguno: hay %d", len(lista))
	}
}
