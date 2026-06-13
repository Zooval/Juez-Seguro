// Package crypto reúne utilidades criptográficas seguras compartidas por el
// backend.
//
// Reglas §7.2 y §7.3: no se implementan algoritmos criptográficos a mano. Este
// paquete solo usa primitivas de la biblioteca estándar (SHA-256, comparación
// en tiempo constante) y define puertos (interfaces) para la firma de grupo,
// cuya implementación con drand/kyber pertenece al microservicio validador.
package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
)

// HashDocumento calcula el SHA-256 de un documento. Es la base de la
// verificación de integridad (SEC-17) y de la verificación periódica (SEC-22).
func HashDocumento(datos []byte) [32]byte {
	return sha256.Sum256(datos)
}

// EnlazarBloque encadena criptográficamente un bloque con el anterior (SEC-24):
// devuelve SHA-256(hashAnterior || hashDocumento). Para el bloque génesis se usa
// un hashAnterior en cero. Alterar cualquier registro histórico invalida toda la
// cadena subsiguiente, lo que permite detectar manipulación.
func EnlazarBloque(hashAnterior, hashDocumento [32]byte) [32]byte {
	concatenado := make([]byte, 0, len(hashAnterior)+len(hashDocumento))
	concatenado = append(concatenado, hashAnterior[:]...)
	concatenado = append(concatenado, hashDocumento[:]...)
	return sha256.Sum256(concatenado)
}

// IgualConstante compara dos secuencias de bytes en tiempo constante para evitar
// fugas por canal lateral de temporización (regla §7.3). Devuelve true solo si
// son idénticas en longitud y contenido.
func IgualConstante(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
