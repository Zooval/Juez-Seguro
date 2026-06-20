package persistencia

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// ErrCadenaRota indica que la continuidad criptográfica del ledger se rompió:
// algún bloque histórico fue alterado.
var ErrCadenaRota = errors.New("persistencia: la cadena del ledger fue alterada")

// hashGenesis es el hash anterior del primer bloque del ledger (todo en cero).
var hashGenesis [32]byte

// BloqueLedger es un fallo visto como bloque encadenado del ledger (SEC-24).
type BloqueLedger struct {
	Posicion      int64
	HashDocumento [32]byte
	KeyImage      []byte // prueba de firma de grupo: liga la firma al bloque
	HashAnterior  [32]byte
	HashBloque    [32]byte
}

// HashBloque implementa la fórmula de RF-24:
//
//	Hash_N = SHA256( Contenido_Fallo || Key_Image || Hash_N-1 )
//
// Liga el contenido del fallo (su hash) y su prueba criptográfica (key image) al
// hash del bloque anterior. Así, alterar cualquier registro histórico cambia su
// hash y rompe todos los enlaces posteriores de la cadena.
func HashBloque(hashDocumento [32]byte, keyImage []byte, hashAnterior [32]byte) [32]byte {
	h := sha256.New()
	h.Write(hashDocumento[:])
	h.Write(keyImage)
	h.Write(hashAnterior[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerificarCadena recorre el ledger (bloques ordenados por posición ascendente) y
// comprueba la continuidad criptográfica (RF-24, criterio 3). Devuelve
// ErrCadenaRota en la primera discontinuidad: ya sea porque un bloque no enlaza
// con el hash del anterior, o porque su hash no corresponde a su contenido. Un
// solo registro histórico alterado invalida ese bloque y todos los siguientes.
func VerificarCadena(bloques []BloqueLedger) error {
	anterior := hashGenesis
	for _, b := range bloques {
		if b.HashAnterior != anterior {
			return fmt.Errorf("%w: el bloque en posición %d no enlaza con el anterior", ErrCadenaRota, b.Posicion)
		}
		esperado := HashBloque(b.HashDocumento, b.KeyImage, b.HashAnterior)
		if esperado != b.HashBloque {
			return fmt.Errorf("%w: el bloque en posición %d fue alterado", ErrCadenaRota, b.Posicion)
		}
		anterior = b.HashBloque
	}
	return nil
}
