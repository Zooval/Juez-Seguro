package persistencia

import (
	"context"
	"errors"
	"testing"
	"time"

	"juezseguro/core/internal/domain"
)

func registroValido() domain.RegistroAuditoria {
	var hash [32]byte
	hash[0] = 0xAB
	return domain.RegistroAuditoria{
		OcurridoEn:       time.Unix(1700000000, 0).UTC(),
		HashDocumento:    hash,
		Resultado:        domain.ValidacionAceptada,
		PseudonimoEmisor: "tribunal-0011223344556677",
	}
}

func TestRepositorioAuditoriaMemoriaRoundTrip(t *testing.T) {
	repo := NuevoRepositorioAuditoriaMemoria(func() time.Time { return time.Unix(1700001000, 0).UTC() })
	ctx := context.Background()

	if err := repo.Registrar(ctx, "fallo-uno", registroValido()); err != nil {
		t.Fatalf("registrando evento: %v", err)
	}

	lista, err := repo.Listar(ctx, 10)
	if err != nil {
		t.Fatalf("listando eventos: %v", err)
	}
	if len(lista) != 1 {
		t.Fatalf("se esperaba 1 evento, hay %d", len(lista))
	}
	got := lista[0]
	if got.Referencia != "fallo-uno" {
		t.Fatalf("referencia = %q", got.Referencia)
	}
	if got.Resultado != domain.ValidacionAceptada {
		t.Fatalf("resultado = %q", got.Resultado)
	}
	if got.RegistradoEn.IsZero() {
		t.Fatal("RegistradoEn no se fijó")
	}
}

func TestRepositorioAuditoriaMemoriaConservaCifrado(t *testing.T) {
	repo := NuevoRepositorioAuditoriaMemoria(nil)
	ctx := context.Background()

	reg := registroValido()
	reg.CifradoIdentidad = []byte{0x0A, 0x0B, 0x0C, 0x0D}
	if err := repo.Registrar(ctx, "con-cifrado", reg); err != nil {
		t.Fatalf("registrando: %v", err)
	}
	lista, _ := repo.Listar(ctx, 10)
	if len(lista) != 1 {
		t.Fatalf("se esperaba 1 evento, hay %d", len(lista))
	}
	if string(lista[0].CifradoIdentidad) != string(reg.CifradoIdentidad) {
		t.Fatalf("no se conservó CifradoIdentidad: %v", lista[0].CifradoIdentidad)
	}
}

func TestRepositorioAuditoriaMemoriaIdempotente(t *testing.T) {
	repo := NuevoRepositorioAuditoriaMemoria(nil)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := repo.Registrar(ctx, "misma-ref", registroValido()); err != nil {
			t.Fatalf("registro %d: %v", i, err)
		}
	}
	lista, err := repo.Listar(ctx, 10)
	if err != nil {
		t.Fatalf("listando: %v", err)
	}
	if len(lista) != 1 {
		t.Fatalf("la redentrega no debe duplicar: hay %d eventos", len(lista))
	}
}

func TestRepositorioAuditoriaMemoriaRechazaInvalidos(t *testing.T) {
	repo := NuevoRepositorioAuditoriaMemoria(nil)
	ctx := context.Background()

	if err := repo.Registrar(ctx, "", registroValido()); !errors.Is(err, ErrReferenciaVacia) {
		t.Fatalf("referencia vacía: err = %v; se esperaba ErrReferenciaVacia", err)
	}

	sinHash := registroValido()
	sinHash.HashDocumento = [32]byte{}
	if err := repo.Registrar(ctx, "ref", sinHash); !errors.Is(err, domain.ErrAuditoriaSinHash) {
		t.Fatalf("sin hash: err = %v; se esperaba ErrAuditoriaSinHash", err)
	}

	sinPseudonimo := registroValido()
	sinPseudonimo.PseudonimoEmisor = ""
	if err := repo.Registrar(ctx, "ref", sinPseudonimo); !errors.Is(err, domain.ErrAuditoriaSinPseudonimo) {
		t.Fatalf("sin pseudónimo: err = %v; se esperaba ErrAuditoriaSinPseudonimo", err)
	}
}

func TestRepositorioAuditoriaMemoriaListarMasRecientePrimero(t *testing.T) {
	repo := NuevoRepositorioAuditoriaMemoria(nil)
	ctx := context.Background()

	for _, ref := range []string{"a", "b", "c"} {
		if err := repo.Registrar(ctx, ref, registroValido()); err != nil {
			t.Fatalf("registrando %q: %v", ref, err)
		}
	}
	lista, err := repo.Listar(ctx, 2)
	if err != nil {
		t.Fatalf("listando: %v", err)
	}
	if len(lista) != 2 {
		t.Fatalf("el límite no se respetó: %d eventos", len(lista))
	}
	if lista[0].Referencia != "c" || lista[1].Referencia != "b" {
		t.Fatalf("orden incorrecto: %q, %q", lista[0].Referencia, lista[1].Referencia)
	}
}
