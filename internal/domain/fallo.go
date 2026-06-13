// Package domain contiene la lógica de negocio pura del Juez Seguro, sin
// dependencias de red, persistencia ni framework alguno (regla §7.4: diseño
// desacoplado). Los adaptadores (gateway, microservicios, cliente) dependen de
// estos tipos, nunca al revés.
package domain

import "errors"

// Errores de dominio expuestos como sentinel errors para permitir manejo
// explícito por parte de los llamadores (regla §7.1: cero código flojo).
var (
	ErrIdentificadorVacio = errors.New("domain: el fallo requiere un identificador UUIDv7")
	ErrDocumentoVacio     = errors.New("domain: el documento cifrado del fallo no puede estar vacío")
	ErrPruebaVacia        = errors.New("domain: el fallo debe incluir su prueba criptográfica de firma de grupo")
)

// Fallo es una sentencia judicial anónima verificable.
//
// Invariante de anonimato (SEC-12): la estructura NO contiene ningún campo que
// identifique al magistrado emisor. Solo guarda el documento cifrado y la
// prueba criptográfica que demuestra que fue firmado por un miembro legítimo
// del tribunal mediante firma de grupo de umbral k-de-n (SEC-10, SEC-16).
type Fallo struct {
	// ID es un UUIDv7 (timestamp monótono embebido a nivel de bits) que sirve
	// además como nonce anti-replay dentro de la ventana operativa del Jitter.
	ID string

	// DocumentoCifrado es el contenido del fallo cifrado en el cliente. El
	// backend nunca lo descifra (SEC-25): se persiste y reenvía tal cual.
	DocumentoCifrado []byte

	// PruebaFirmaGrupo es la firma de grupo que prueba la pertenencia al
	// tribunal sin revelar al individuo. Su verificación matemática es
	// responsabilidad del microservicio validador (paquete crypto, puerto
	// VerificadorFirmaGrupo).
	PruebaFirmaGrupo []byte
}

// Validar garantiza los invariantes estructurales del fallo antes de procesarlo
// o persistirlo. Devuelve el primer invariante incumplido.
func (f Fallo) Validar() error {
	if f.ID == "" {
		return ErrIdentificadorVacio
	}
	if len(f.DocumentoCifrado) == 0 {
		return ErrDocumentoVacio
	}
	if len(f.PruebaFirmaGrupo) == 0 {
		return ErrPruebaVacia
	}
	return nil
}
