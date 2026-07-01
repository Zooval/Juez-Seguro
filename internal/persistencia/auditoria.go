package persistencia

import (
	"context"
	"errors"
	"sync"
	"time"

	"juezseguro/core/internal/domain"
)

// ErrReferenciaVacia se devuelve al registrar un evento de auditoría sin la
// referencia (UUIDv7) del fallo que lo origina.
var ErrReferenciaVacia = errors.New("persistencia: el evento de auditoría requiere una referencia")

// RegistroAlmacenado es la vista de un evento ya persistido en la base de
// auditoría, FÍSICAMENTE AISLADA de la base de fallos (SEC-18). No contiene —ni
// puede contener— identidad real del emisor: solo su referencia pseudónima
// (SEC-19), la marca de tiempo, el hash del documento y el resultado de la
// validación.
type RegistroAlmacenado struct {
	// Referencia es el UUIDv7 del fallo auditado. Correlaciona el evento con el
	// fallo del ledger SIN identificar al juez; su sello temporal embebido es la
	// marca inmutable del evento (SEC-23).
	Referencia       string
	OcurridoEn       time.Time
	HashDocumento    [32]byte
	Resultado        domain.ResultadoValidacion
	PseudonimoEmisor string
	// CifradoIdentidad es la identidad cifrada hacia la clave de umbral de
	// auditoría (SEC-19), conservada para una eventual revelación k-de-n. Opcional
	// y opaca: el backend no puede descifrarla. Nunca se expone en la vista
	// pseudónima del auditor.
	CifradoIdentidad []byte
	// RegistradoEn es el instante en que el evento se escribió en la base de
	// auditoría (distinto de OcurridoEn, el sello del fallo).
	RegistradoEn time.Time
}

// RepositorioAuditoria es el puerto de la base de auditoría aislada: agrega
// eventos (append-only) y los consulta. Nunca expone una operación de
// actualización o borrado — la inmutabilidad es un invariante del puerto, no una
// política opcional (SEC-21).
type RepositorioAuditoria interface {
	// Registrar agrega un evento de auditoría asociado a `referencia` (el UUIDv7
	// del fallo). Es idempotente: si la referencia ya tiene evento (redentrega de
	// un mensaje ya procesado), no es un error y no se duplica.
	Registrar(ctx context.Context, referencia string, r domain.RegistroAuditoria) error
	// Listar devuelve los eventos más recientes (hasta `limite`), del más reciente
	// al más antiguo, para la consulta del auditor (SEC-20) y la verificación de
	// integridad (SEC-22).
	Listar(ctx context.Context, limite int) ([]RegistroAlmacenado, error)
}

// validarEntrada comprueba los invariantes comunes a memoria y PostgreSQL antes
// de persistir un evento.
func validarEntrada(referencia string, r domain.RegistroAuditoria) error {
	if referencia == "" {
		return ErrReferenciaVacia
	}
	return r.Validar()
}

// RepositorioAuditoriaMemoria es una implementación en memoria, segura para
// concurrencia, útil para pruebas y para entornos sin base de datos.
type RepositorioAuditoriaMemoria struct {
	mu      sync.Mutex
	eventos map[string]RegistroAlmacenado
	orden   []string // referencias en orden de inserción
	reloj   func() time.Time
}

// NuevoRepositorioAuditoriaMemoria construye el repositorio en memoria con la
// fuente de tiempo dada (para RegistradoEn).
func NuevoRepositorioAuditoriaMemoria(reloj func() time.Time) *RepositorioAuditoriaMemoria {
	if reloj == nil {
		reloj = time.Now
	}
	return &RepositorioAuditoriaMemoria{
		eventos: make(map[string]RegistroAlmacenado),
		reloj:   reloj,
	}
}

// Registrar agrega el evento si la referencia es nueva; si ya existe, lo confirma
// sin duplicar (idempotencia).
func (r *RepositorioAuditoriaMemoria) Registrar(_ context.Context, referencia string, reg domain.RegistroAuditoria) error {
	if err := validarEntrada(referencia, reg); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, existe := r.eventos[referencia]; existe {
		return nil
	}
	r.eventos[referencia] = RegistroAlmacenado{
		Referencia:       referencia,
		OcurridoEn:       reg.OcurridoEn,
		HashDocumento:    reg.HashDocumento,
		Resultado:        reg.Resultado,
		PseudonimoEmisor: reg.PseudonimoEmisor,
		CifradoIdentidad: reg.CifradoIdentidad,
		RegistradoEn:     r.reloj(),
	}
	r.orden = append(r.orden, referencia)
	return nil
}

// Listar devuelve los eventos más recientes (hasta `limite`), del más reciente al
// más antiguo.
func (r *RepositorioAuditoriaMemoria) Listar(_ context.Context, limite int) ([]RegistroAlmacenado, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limite <= 0 || limite > len(r.orden) {
		limite = len(r.orden)
	}
	out := make([]RegistroAlmacenado, 0, limite)
	for i := len(r.orden) - 1; i >= 0 && len(out) < limite; i-- {
		out = append(out, r.eventos[r.orden[i]])
	}
	return out, nil
}
