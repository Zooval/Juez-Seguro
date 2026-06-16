package crypto

import "errors"

// Errores de la verificación de integridad (SEC-17).
var (
	// ErrIntegridadComprometida indica que el documento fue alterado en
	// tránsito: el hash recalculado no coincide con el esperado.
	ErrIntegridadComprometida = errors.New("crypto: integridad comprometida: el documento fue alterado en tránsito")
	// ErrHashEsperadoInvalido indica que el hash de referencia no tiene el
	// tamaño de un SHA-256 (32 bytes).
	ErrHashEsperadoInvalido = errors.New("crypto: el hash esperado debe medir 32 bytes (SHA-256)")
)

// VerificarIntegridad recalcula el SHA-256 de `documento` y lo compara en tiempo
// constante (regla §7.3) con `hashEsperado`, que proviene de una fuente confiable
// —típicamente el hash firmado por el magistrado y validado en SEC-10—.
//
// SEC-17: ante la modificación de un solo carácter, número o coma del documento,
// el hash difiere y se devuelve ErrIntegridadComprometida, rechazando la
// operación. Devuelve nil solo si el contenido llegó intacto bit a bit.
func VerificarIntegridad(documento []byte, hashEsperado [32]byte) error {
	actual := HashDocumento(documento)
	if !IgualConstante(actual[:], hashEsperado[:]) {
		return ErrIntegridadComprometida
	}
	return nil
}

// VerificarIntegridadDesdeBytes verifica la integridad cuando el hash esperado
// llega serializado (p. ej. dentro del sobre que cruza la red). Rechaza con
// ErrHashEsperadoInvalido si el hash no mide exactamente 32 bytes antes de
// comparar, evitando comparaciones contra referencias truncadas o malformadas.
func VerificarIntegridadDesdeBytes(documento, hashEsperado []byte) error {
	if len(hashEsperado) != 32 {
		return ErrHashEsperadoInvalido
	}
	var esperado [32]byte
	copy(esperado[:], hashEsperado)
	return VerificarIntegridad(documento, esperado)
}
