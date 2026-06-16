package crypto

import (
	"errors"
	"testing"
)

func TestVerificarIntegridadDocumentoIntacto(t *testing.T) {
	doc := []byte(`{"caso":"042/2026","decision":"ha lugar","monto":1500}`)
	hash := HashDocumento(doc)

	if err := VerificarIntegridad(doc, hash); err != nil {
		t.Fatalf("un documento intacto no debería fallar: %v", err)
	}
}

// TestVerificarIntegridadDetectaUnSoloCambio cubre el corazón de SEC-17: alterar
// un único carácter, número o coma respecto del documento original debe hacer
// fallar la verificación.
func TestVerificarIntegridadDetectaUnSoloCambio(t *testing.T) {
	original := []byte(`{"caso":"042/2026","decision":"ha lugar","monto":1500}`)
	hashOriginal := HashDocumento(original)

	casos := []struct {
		nombre   string
		alterado string
	}{
		{"una letra", `{"caso":"042/2026","decision":"hb lugar","monto":1500}`},
		{"un número", `{"caso":"042/2026","decision":"ha lugar","monto":1600}`},
		{"una coma por punto y coma", `{"caso":"042/2026";"decision":"ha lugar","monto":1500}`},
		{"un espacio extra", `{"caso":"042/2026","decision":"ha  lugar","monto":1500}`},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			err := VerificarIntegridad([]byte(c.alterado), hashOriginal)
			if !errors.Is(err, ErrIntegridadComprometida) {
				t.Fatalf("se esperaba ErrIntegridadComprometida, se obtuvo %v", err)
			}
		})
	}
}

func TestVerificarIntegridadDesdeBytes(t *testing.T) {
	doc := []byte("documento de prueba")
	hash := HashDocumento(doc)

	t.Run("hash válido y documento intacto", func(t *testing.T) {
		if err := VerificarIntegridadDesdeBytes(doc, hash[:]); err != nil {
			t.Fatalf("no debería fallar: %v", err)
		}
	})

	t.Run("hash de longitud incorrecta", func(t *testing.T) {
		if err := VerificarIntegridadDesdeBytes(doc, hash[:31]); !errors.Is(err, ErrHashEsperadoInvalido) {
			t.Fatalf("se esperaba ErrHashEsperadoInvalido, se obtuvo %v", err)
		}
	})

	t.Run("documento alterado", func(t *testing.T) {
		err := VerificarIntegridadDesdeBytes([]byte("documento alterado"), hash[:])
		if !errors.Is(err, ErrIntegridadComprometida) {
			t.Fatalf("se esperaba ErrIntegridadComprometida, se obtuvo %v", err)
		}
	})
}
