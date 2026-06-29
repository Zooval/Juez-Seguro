package expedientes

import (
	"errors"
	"testing"
)

// fuenteFija devuelve siempre el mismo índice, para hacer el sorteo determinista.
type fuenteFija struct{ indice int }

func (f fuenteFija) Intn(int) (int, error) { return f.indice, nil }

func TestSortearEligeAlCandidatoDelIndice(t *testing.T) {
	// Tras ordenar: [juez.azul, juez.rojo, juez.verde]; el índice 1 → juez.rojo.
	candidatos := []string{"juez.verde", "juez.azul", "juez.rojo"}
	got, err := Sortear(candidatos, fuenteFija{indice: 1})
	if err != nil {
		t.Fatalf("sorteo válido no debería fallar: %v", err)
	}
	if got != "juez.rojo" {
		t.Fatalf("se esperaba juez.rojo, se obtuvo %q", got)
	}
}

func TestSortearSinCandidatosError(t *testing.T) {
	if _, err := Sortear(nil, fuenteFija{}); !errors.Is(err, ErrSinJuecesElegibles) {
		t.Fatalf("sin candidatos debe devolver ErrSinJuecesElegibles, dio %v", err)
	}
}

func TestFuenteCriptoDevuelveIndiceEnRango(t *testing.T) {
	f := FuenteCripto{}
	for i := 0; i < 100; i++ {
		v, err := f.Intn(3)
		if err != nil {
			t.Fatalf("Intn no debería fallar: %v", err)
		}
		if v < 0 || v >= 3 {
			t.Fatalf("índice fuera de rango: %d", v)
		}
	}
	if _, err := f.Intn(0); err == nil {
		t.Fatal("Intn(0) debería fallar (rango inválido)")
	}
}
