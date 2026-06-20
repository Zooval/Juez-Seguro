package persistencia

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"juezseguro/core/internal/domain"
)

// terminosIdentidad son subcadenas que delatarían identidad del emisor en un
// nombre de campo o columna (SEC-12).
var terminosIdentidad = []string{
	"juez", "magistrado", "emisor", "firmante", "autor",
	"cedula", "cédula", "dni", "usuario", "nombre", "identidad",
}

// TestEstructurasNoContienenIdentidad garantiza que ni el modelo de dominio ni
// la vista almacenada tienen un campo capaz de portar identidad del juez emisor.
func TestEstructurasNoContienenIdentidad(t *testing.T) {
	tipos := []reflect.Type{
		reflect.TypeOf(domain.Fallo{}),
		reflect.TypeOf(FalloAlmacenado{}),
	}
	for _, tipo := range tipos {
		for i := 0; i < tipo.NumField(); i++ {
			campo := strings.ToLower(tipo.Field(i).Name)
			for _, termino := range terminosIdentidad {
				if strings.Contains(campo, termino) {
					t.Fatalf("%s.%s podría contener identidad del emisor (viola SEC-12)", tipo.Name(), tipo.Field(i).Name)
				}
			}
		}
	}
}

func falloDePrueba() domain.Fallo {
	return domain.Fallo{
		ID:               "018f9b3e-0000-7000-8000-000000000001",
		DocumentoCifrado: []byte("documento-cifrado"),
		PruebaFirmaGrupo: []byte("prueba-de-firma-de-grupo"),
	}
}

func TestRepositorioMemoriaRoundTrip(t *testing.T) {
	momento := time.Date(2026, 6, 19, 10, 0, 0, 0, time.UTC)
	repo := NuevoRepositorioMemoria(func() time.Time { return momento })
	f := falloDePrueba()

	if err := repo.Guardar(context.Background(), f); err != nil {
		t.Fatalf("guardar no debería fallar: %v", err)
	}
	got, err := repo.ObtenerPorID(context.Background(), f.ID)
	if err != nil {
		t.Fatalf("obtener no debería fallar: %v", err)
	}
	if got.ID != f.ID || string(got.DocumentoCifrado) != string(f.DocumentoCifrado) {
		t.Fatalf("round-trip alteró el fallo: %+v", got)
	}
	if got.HashDocumento == ([32]byte{}) {
		t.Fatal("debió calcularse y almacenarse el hash de integridad")
	}
	if !got.CreadoEn.Equal(momento) {
		t.Fatalf("marca de tiempo inesperada: %v", got.CreadoEn)
	}
}

func TestObtenerInexistente(t *testing.T) {
	repo := NuevoRepositorioMemoria(time.Now)
	if _, err := repo.ObtenerPorID(context.Background(), "no-existe"); !errors.Is(err, ErrFalloNoEncontrado) {
		t.Fatalf("se esperaba ErrFalloNoEncontrado, se obtuvo %v", err)
	}
}

func TestGuardarFalloInvalidoSePropagaError(t *testing.T) {
	repo := NuevoRepositorioMemoria(time.Now)
	// Fallo sin prueba criptográfica: el dominio debe rechazarlo.
	invalido := domain.Fallo{ID: "x", DocumentoCifrado: []byte("doc")}
	if err := repo.Guardar(context.Background(), invalido); err == nil {
		t.Fatal("se esperaba error de validación de dominio")
	}
}

func TestLedgerEnMemoriaSeEncadenaYVerifica(t *testing.T) {
	repo := NuevoRepositorioMemoria(time.Now)
	for i := 1; i <= 3; i++ {
		f := domain.Fallo{
			ID:               fmt.Sprintf("blk-%d", i),
			DocumentoCifrado: []byte(fmt.Sprintf("doc-%d", i)),
			PruebaFirmaGrupo: []byte(fmt.Sprintf("firma-%d", i)),
		}
		if err := repo.Guardar(context.Background(), f); err != nil {
			t.Fatalf("guardando bloque %d: %v", i, err)
		}
	}
	if err := repo.VerificarLedger(context.Background()); err != nil {
		t.Fatalf("el ledger en memoria debería ser válido: %v", err)
	}
	got, err := repo.ObtenerPorID(context.Background(), "blk-3")
	if err != nil {
		t.Fatalf("obteniendo bloque 3: %v", err)
	}
	if got.Posicion != 3 {
		t.Fatalf("posición esperada 3, fue %d", got.Posicion)
	}
	if got.HashBloque == ([32]byte{}) {
		t.Fatal("el bloque debería tener hash de bloque calculado")
	}
}
