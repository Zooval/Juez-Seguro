package crypto

import (
	"crypto/ed25519"
	"errors"
)

// Errores de la verificación de la firma de grupo (SEC-10).
var (
	// ErrFirmaInvalida indica que la firma no verifica contra la clave pública
	// del tribunal: el fallo no proviene de un miembro legítimo o fue alterado.
	ErrFirmaInvalida = errors.New("crypto: firma de grupo inválida")
	// ErrClavePublicaTamano indica que la clave pública del tribunal no mide los
	// 32 bytes de una clave ed25519.
	ErrClavePublicaTamano = errors.New("crypto: la clave pública del tribunal debe medir 32 bytes (ed25519)")
	// ErrFirmaTamano indica que la firma no mide los 64 bytes de una firma
	// ed25519.
	ErrFirmaTamano = errors.New("crypto: la firma de grupo debe medir 64 bytes (ed25519)")
)

// VerificadorEd25519 verifica las firmas de grupo de umbral que el cliente
// produce con FROST(Ed25519).
//
// Una firma agregada FROST(Ed25519) es una firma Ed25519 estándar (RFC 8032):
// su verificación usa la misma ecuación de Schnorr/EdDSA contra la clave pública
// grupal del tribunal. Por eso se verifica con la implementación de la
// biblioteca estándar de Go —auditada y de tiempo constante (§7.2/§7.3)— sin
// implementar matemática propia. Demuestra que el fallo proviene de un miembro
// legítimo del tribunal sin revelar qué magistrado firmó (SEC-10, SEC-16).
type VerificadorEd25519 struct{}

// Aseguramos en tiempo de compilación que satisface el puerto del dominio.
var _ VerificadorFirmaGrupo = VerificadorEd25519{}

// Verificar comprueba que `firma` es una firma de grupo válida sobre `mensaje`
// respecto a `clavePublicaTribunal`. Devuelve nil si es válida; un error de
// tamaño si las longitudes no corresponden a ed25519; o ErrFirmaInvalida si la
// verificación criptográfica falla.
func (VerificadorEd25519) Verificar(mensaje, firma, clavePublicaTribunal []byte) error {
	if len(clavePublicaTribunal) != ed25519.PublicKeySize {
		return ErrClavePublicaTamano
	}
	if len(firma) != ed25519.SignatureSize {
		return ErrFirmaTamano
	}
	if !ed25519.Verify(ed25519.PublicKey(clavePublicaTribunal), mensaje, firma) {
		return ErrFirmaInvalida
	}
	return nil
}
