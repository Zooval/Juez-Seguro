package domain

import (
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
