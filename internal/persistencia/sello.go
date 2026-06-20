package persistencia

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Errores del sello temporal (SEC-23).
var (
	ErrUUIDInvalido       = errors.New("persistencia: identificador UUID inválido")
	ErrNoEsUUIDv7         = errors.New("persistencia: el identificador no es un UUIDv7")
	ErrSelloInconsistente = errors.New("persistencia: la marca de tiempo almacenada no coincide con el sello del UUIDv7")
)

// GenerarUUIDv7 genera un UUIDv7: un identificador único que embebe en sus
// primeros 48 bits la marca de tiempo de creación en milisegundos Unix. Es el
// sello temporal confiable e irrefutable (SEC-23 / RF-23, FPT_STM.1): la marca se
// fija en el momento de creación, es independiente del reloj de la base de datos
// y, al residir en la clave primaria append-only, no puede alterarse sin dejar
// rastro.
func GenerarUUIDv7() (string, error) {
	return uuidv7DesdeMs(time.Now().UnixMilli())
}

func uuidv7DesdeMs(ms int64) (string, error) {
	if ms < 0 {
		return "", errors.New("persistencia: marca de tiempo negativa")
	}
	var b [16]byte
	// Milisegundos Unix en big-endian; se toman los 48 bits bajos (octetos 0..5).
	var tiempo [8]byte
	binary.BigEndian.PutUint64(tiempo[:], uint64(ms))
	copy(b[0:6], tiempo[2:])

	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("persistencia: generando UUIDv7: %w", err)
	}
	b[6] = (b[6] & 0x0F) | 0x70 // versión 7
	b[8] = (b[8] & 0x3F) | 0x80 // variante RFC 4122
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// TimestampDeUUIDv7 extrae la marca de tiempo embebida en un UUIDv7. Es la marca
// confiable que se muestra en el historial del fallo: se fijó al crear el
// identificador y no depende del reloj del servidor, por lo que un cambio
// posterior del reloj no la altera (RF-23, criterio 2).
func TimestampDeUUIDv7(id string) (time.Time, error) {
	limpio := strings.ReplaceAll(id, "-", "")
	if len(limpio) != 32 {
		return time.Time{}, ErrUUIDInvalido
	}
	octetos, err := hex.DecodeString(limpio)
	if err != nil {
		return time.Time{}, ErrUUIDInvalido
	}
	if octetos[6]>>4 != 7 {
		return time.Time{}, ErrNoEsUUIDv7
	}
	var ms int64
	for i := 0; i < 6; i++ {
		ms = (ms << 8) | int64(octetos[i])
	}
	return time.UnixMilli(ms).UTC(), nil
}

// VerificarSelloTemporal comprueba que la marca almacenada `creadoEn` coincide,
// dentro de `tolerancia`, con el sello inmutable del UUIDv7. Una discrepancia
// delata que el reloj del servidor estaba manipulado al insertar, o que el
// registro fue alterado. La marca de referencia, válida como evidencia, es
// siempre la del UUIDv7.
func VerificarSelloTemporal(id string, creadoEn time.Time, tolerancia time.Duration) error {
	sello, err := TimestampDeUUIDv7(id)
	if err != nil {
		return err
	}
	delta := creadoEn.Sub(sello)
	if delta < 0 {
		delta = -delta
	}
	if delta > tolerancia {
		return ErrSelloInconsistente
	}
	return nil
}
