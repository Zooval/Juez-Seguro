package persistencia

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

// cadenaDe construye una cadena válida de n bloques.
func cadenaDe(n int) []BloqueLedger {
	bloques := make([]BloqueLedger, 0, n)
	anterior := hashGenesis
	for i := 1; i <= n; i++ {
		hashDoc := sha256.Sum256([]byte(fmt.Sprintf("fallo-%d", i)))
		prueba := []byte(fmt.Sprintf("firma-%d", i))
		b := BloqueLedger{
			Posicion:      int64(i),
			HashDocumento: hashDoc,
			KeyImage:      prueba,
			HashAnterior:  anterior,
			HashBloque:    HashBloque(hashDoc, prueba, anterior),
		}
		bloques = append(bloques, b)
		anterior = b.HashBloque
	}
	return bloques
}

func TestCadenaValidaSeVerifica(t *testing.T) {
	if err := VerificarCadena(cadenaDe(4)); err != nil {
		t.Fatalf("una cadena bien construida no debería fallar: %v", err)
	}
}

func TestCadenaVaciaEsValida(t *testing.T) {
	if err := VerificarCadena(nil); err != nil {
		t.Fatalf("la cadena vacía debería ser válida: %v", err)
	}
}

// TestAlterarBloqueHistoricoRompeCadena cubre el corazón de SEC-24: cambiar un
// registro histórico (sin más) invalida la verificación.
func TestAlterarBloqueHistoricoRompeCadena(t *testing.T) {
	c := cadenaDe(4)
	c[1].HashDocumento[0] ^= 0xFF // altera el contenido del 2º bloque

	if err := VerificarCadena(c); !errors.Is(err, ErrCadenaRota) {
		t.Fatalf("se esperaba ErrCadenaRota, se obtuvo %v", err)
	}
}

// TestRecalcularBloqueAlteradoNoSalvaLaCadena demuestra la propiedad fuerte: un
// atacante que altera un bloque y recalcula SU propio hash igual es detectado,
// porque el hash del bloque siguiente ya no enlaza.
func TestRecalcularBloqueAlteradoNoSalvaLaCadena(t *testing.T) {
	c := cadenaDe(4)
	// Altera el 2º bloque y recalcula su propio hash para encubrirlo.
	c[1].HashDocumento[0] ^= 0xFF
	c[1].HashBloque = HashBloque(c[1].HashDocumento, c[1].KeyImage, c[1].HashAnterior)

	// El 3er bloque sigue enlazando con el hash viejo del 2º -> discontinuidad.
	if err := VerificarCadena(c); !errors.Is(err, ErrCadenaRota) {
		t.Fatalf("la cadena debería seguir rota tras el encubrimiento, se obtuvo %v", err)
	}
}

func TestAlterarEnlaceRompeCadena(t *testing.T) {
	c := cadenaDe(3)
	c[2].HashAnterior[5] ^= 0xFF // rompe el enlace del 3er bloque

	if err := VerificarCadena(c); !errors.Is(err, ErrCadenaRota) {
		t.Fatalf("se esperaba ErrCadenaRota por enlace alterado, se obtuvo %v", err)
	}
}
