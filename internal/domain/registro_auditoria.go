package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Errores de dominio del registro de auditoría.
var (
	ErrAuditoriaSinHash       = errors.New("domain: el registro de auditoría requiere el hash del documento")
	ErrAuditoriaSinPseudonimo = errors.New("domain: el registro de auditoría requiere un pseudónimo verificable")
)

// ResultadoValidacion expresa el desenlace de la verificación de un fallo.
type ResultadoValidacion string

const (
	ValidacionAceptada  ResultadoValidacion = "ACEPTADA"
	ValidacionRechazada ResultadoValidacion = "RECHAZADA"
)

// RegistroAuditoria es un evento de la base de auditoría, físicamente aislada
// de la base de fallos (SEC-18). No contiene identidades reales: solo un
// pseudónimo verificable (SEC-19) que únicamente el proceso de umbral k-de-n
// (SEC-15) puede resolver a una identidad concreta.
type RegistroAuditoria struct {
	// OcurridoEn es la marca de tiempo del evento. Su inmutabilidad frente a
	// cambios del reloj del servidor se garantiza en la capa de persistencia
	// (SEC-23).
	OcurridoEn time.Time

	// HashDocumento es el SHA-256 del documento auditado (SEC-22).
	HashDocumento [32]byte

	// Resultado indica si la verificación del fallo fue aceptada o rechazada.
	Resultado ResultadoValidacion

	// PseudonimoEmisor es la referencia pseudónima del magistrado (SEC-19),
	// nunca su identidad real.
	PseudonimoEmisor string

	// CifradoIdentidad es la identidad del juez CIFRADA hacia la clave de umbral
	// de auditoría (SEC-15/19), en su forma en alambre `C1(32)||nonce(24)||AEAD`.
	// Es opcional: solo llega cuando el emisor la adjunta. NUNCA es texto plano —
	// el backend no posee ninguna clave para descifrarla; únicamente el quórum
	// k-de-n de auditores, ejecutando la ceremonia de revelación, puede abrirla.
	// Se conserva para que esa revelación autorizada sea posible en el futuro.
	CifradoIdentidad []byte
}

// Validar garantiza los invariantes del registro antes de persistirlo en el
// ledger de auditoría.
func (r RegistroAuditoria) Validar() error {
	var hashCero [32]byte
	if r.HashDocumento == hashCero {
		return ErrAuditoriaSinHash
	}
	if r.PseudonimoEmisor == "" {
		return ErrAuditoriaSinPseudonimo
	}
	if r.Resultado != ValidacionAceptada && r.Resultado != ValidacionRechazada {
		return fmt.Errorf("domain: resultado de validación desconocido: %q", r.Resultado)
	}
	return nil
}

// PseudonimoDesdeClave deriva la referencia pseudónima del emisor a partir de la
// clave pública del tribunal: SHA-256 de la clave, truncado y en hexadecimal.
//
// Es DETERMINISTA y VERIFICABLE (cualquiera con la clave pública del grupo
// recomputa el mismo pseudónimo) y NO contiene identidad real alguna (SEC-18:
// «sin guardar identidades reales»). En el camino vivo actual el tribunal firma
// con una única clave de grupo, por lo que el pseudónimo identifica al *tribunal*,
// no al juez concreto. La referencia pseudónima por-emisor —verificable y
// reversible solo por el quórum k-de-n— es alcance de SEC-19, que reutilizará el
// `cifrado_identidad` del sobre y la ceremonia de umbral (SEC-15).
func PseudonimoDesdeClave(clavePublica []byte) string {
	suma := sha256.Sum256(clavePublica)
	return "tribunal-" + hex.EncodeToString(suma[:8])
}

// Tamaños de la forma en alambre del cifrado de identidad
// (`C1(32)||nonce(24)||AEAD`), espejo de
// `seguridad::desanonimizacion::CifradoIdentidad::desde_bytes`. El punto efímero
// C1 son los primeros 32 bytes; se exige al menos C1||nonce para considerar el
// cifrado estructuralmente presente.
const (
	tamanoPuntoC1                = 32
	tamanoNonceIdentidad         = 24
	TamanoMinimoCifradoIdentidad = tamanoPuntoC1 + tamanoNonceIdentidad
)

// PseudonimoVerificable deriva la referencia pseudónima verificable del emisor
// (SEC-19).
//
// Cuando el sobre trae la identidad cifrada hacia la clave de umbral de auditoría
// (`cifradoIdentidad`, forma `C1||nonce||AEAD`), el pseudónimo es el punto efímero
// C1 en hexadecimal. C1 es la MISMA manija sobre la que opera la ceremonia de
// revelación k-de-n (`P_i = a_i·C1`): es público por diseño, por sí solo no
// revela identidad, y cualquiera con el cifrado almacenado lo recomputa
// (VERIFICABLE). La identidad real tras ese pseudónimo solo puede revelarse
// reuniendo k partes de auditores; ningún componente del backend puede hacerlo.
//
// Sin identidad cifrada (camino vivo actual: el cliente aún no la adjunta, SEC-15
// no cableado), se recurre al pseudónimo del tribunal a partir de la clave de
// grupo. Un cifrado presente pero malformado (más corto que C1||nonce) se trata
// como ausente para no fabricar una referencia falsa.
func PseudonimoVerificable(cifradoIdentidad, claveGrupo []byte) string {
	if len(cifradoIdentidad) >= TamanoMinimoCifradoIdentidad {
		return "juez:" + hex.EncodeToString(cifradoIdentidad[:tamanoPuntoC1])
	}
	return PseudonimoDesdeClave(claveGrupo)
}
