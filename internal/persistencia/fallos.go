// Package persistencia almacena los fallos de forma anónima (SEC-12 / RF-12,
// FPR_ANO.1): ninguna estructura ni operación contiene identidad del juez
// emisor; solo se persiste el documento cifrado, su prueba de firma de grupo y
// el hash de integridad. Define el puerto de repositorio y una implementación en
// memoria; la implementación PostgreSQL (consultas parametrizadas) está en
// fallos_pg.go.
package persistencia

import (
	"context"
	"errors"
	"sync"
	"time"

	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/domain"
)

// ErrFalloNoEncontrado se devuelve al consultar un fallo inexistente.
var ErrFalloNoEncontrado = errors.New("persistencia: fallo no encontrado")

// FalloAlmacenado es la vista de un fallo persistido: documento, prueba y recibo
// (hash + marca de tiempo). NO contiene —ni puede contener— identidad del
// emisor.
type FalloAlmacenado struct {
	ID               string
	DocumentoCifrado []byte
	PruebaFirmaGrupo []byte
	HashDocumento    [32]byte
	CreadoEn         time.Time
}

// RepositorioFallos persiste y consulta fallos anónimos.
type RepositorioFallos interface {
	// Guardar almacena un fallo, calculando su hash de integridad. Nunca recibe
	// ni almacena identidad del emisor.
	Guardar(ctx context.Context, f domain.Fallo) error
	// ObtenerPorID devuelve la vista pública del fallo, o ErrFalloNoEncontrado.
	ObtenerPorID(ctx context.Context, id string) (FalloAlmacenado, error)
}

// hashDe calcula el hash de integridad del documento de un fallo.
func hashDe(f domain.Fallo) [32]byte {
	return crypto.HashDocumento(f.DocumentoCifrado)
}

// RepositorioMemoria es una implementación en memoria, segura para concurrencia,
// útil para pruebas y para entornos sin base de datos.
type RepositorioMemoria struct {
	mu     sync.Mutex
	fallos map[string]FalloAlmacenado
	reloj  func() time.Time
}

// NuevoRepositorioMemoria construye el repositorio en memoria con la fuente de
// tiempo dada.
func NuevoRepositorioMemoria(reloj func() time.Time) *RepositorioMemoria {
	return &RepositorioMemoria{
		fallos: make(map[string]FalloAlmacenado),
		reloj:  reloj,
	}
}

// Guardar valida los invariantes del fallo y lo almacena con su hash de
// integridad.
func (r *RepositorioMemoria) Guardar(_ context.Context, f domain.Fallo) error {
	if err := f.Validar(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallos[f.ID] = FalloAlmacenado{
		ID:               f.ID,
		DocumentoCifrado: f.DocumentoCifrado,
		PruebaFirmaGrupo: f.PruebaFirmaGrupo,
		HashDocumento:    hashDe(f),
		CreadoEn:         r.reloj(),
	}
	return nil
}

// ObtenerPorID devuelve el fallo almacenado o ErrFalloNoEncontrado.
func (r *RepositorioMemoria) ObtenerPorID(_ context.Context, id string) (FalloAlmacenado, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.fallos[id]
	if !ok {
		return FalloAlmacenado{}, ErrFalloNoEncontrado
	}
	return f, nil
}
