package expedientes

import (
	"crypto/rand"
	"errors"
	"math/big"
	"sort"
)

// ErrSinJuecesElegibles indica que no hay ningún juez habilitado para el nivel de
// la causa, por lo que no puede realizarse el sorteo.
var ErrSinJuecesElegibles = errors.New("expedientes: no hay jueces elegibles para el sorteo")

// FuenteAleatoria entrega un entero uniforme en [0, n). Se inyecta para poder
// fijar el resultado en pruebas; la implementación de producción
// ([FuenteCripto]) usa el CSPRNG del sistema, de modo que el reparto sea
// impredecible (evita que se pueda sesgar la asignación hacia un juez concreto).
type FuenteAleatoria interface {
	Intn(n int) (int, error)
}

// Sortear asigna la causa a un juez elegido al azar entre los candidatos,
// replicando el reparto de causas por sorteo. Devuelve ErrSinJuecesElegibles si
// no hay candidatos. El orden de los candidatos se normaliza para que el sorteo
// sea reproducible dada la misma fuente.
func Sortear(candidatos []string, fuente FuenteAleatoria) (string, error) {
	if len(candidatos) == 0 {
		return "", ErrSinJuecesElegibles
	}
	ordenados := make([]string, len(candidatos))
	copy(ordenados, candidatos)
	sort.Strings(ordenados)

	i, err := fuente.Intn(len(ordenados))
	if err != nil {
		return "", err
	}
	return ordenados[i], nil
}

// FuenteCripto es la fuente de sorteo de producción: usa crypto/rand para un
// índice uniforme e impredecible.
type FuenteCripto struct{}

// Intn devuelve un entero uniforme en [0, n) tomado del CSPRNG del sistema.
func (FuenteCripto) Intn(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("expedientes: rango de sorteo inválido")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}
