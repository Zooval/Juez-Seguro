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

// FalloAlmacenado es la vista de un fallo persistido: documento, prueba, recibo
// (hash) y su posición/enlace en el ledger encadenado (SEC-24). NO contiene —ni
// puede contener— identidad del emisor.
type FalloAlmacenado struct {
	ID               string
	DocumentoCifrado []byte
	PruebaFirmaGrupo []byte
	HashDocumento    [32]byte
	Posicion         int64
	HashAnterior     [32]byte
	HashBloque       [32]byte
	CreadoEn         time.Time
}

// RepositorioFallos persiste y consulta fallos anónimos como un ledger
// encadenado.
type RepositorioFallos interface {
	// Guardar almacena un fallo como nuevo bloque del ledger, enlazándolo con el
	// hash del bloque anterior (SEC-24). Nunca recibe ni almacena identidad.
	Guardar(ctx context.Context, f domain.Fallo) error
	// ObtenerPorID devuelve la vista pública del fallo, o ErrFalloNoEncontrado.
	ObtenerPorID(ctx context.Context, id string) (FalloAlmacenado, error)
	// Listar devuelve las vistas públicas de los fallos más recientes (hasta
	// `limite`), de la más reciente a la más antigua, para la consulta pública.
	// Nunca incluye identidad del emisor (SEC-12).
	Listar(ctx context.Context, limite int) ([]FalloAlmacenado, error)
	// VerificarLedger recorre el ledger completo y comprueba la continuidad
	// criptográfica de la cadena; devuelve ErrCadenaRota si fue alterado (SEC-24).
	VerificarLedger(ctx context.Context) error
	// VerificarIntegridad recalcula el hash de cada documento y lo contrasta con
	// el original, y comprueba la cadena; devuelve un reporte con los fallos
	// comprometidos (SEC-22). No muta nada: el ledger es append-only.
	VerificarIntegridad(ctx context.Context) (ReporteIntegridad, error)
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
	orden  []string // ids en orden de inserción: define la cadena del ledger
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

// Guardar valida el fallo y lo añade como nuevo bloque del ledger, enlazándolo
// con el hash del bloque anterior (SEC-24).
func (r *RepositorioMemoria) Guardar(_ context.Context, f domain.Fallo) error {
	if err := f.Validar(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	anterior := hashGenesis
	posicion := int64(1)
	if n := len(r.orden); n > 0 {
		ultimo := r.fallos[r.orden[n-1]]
		anterior = ultimo.HashBloque
		posicion = ultimo.Posicion + 1
	}

	hashDoc := hashDe(f)
	r.fallos[f.ID] = FalloAlmacenado{
		ID:               f.ID,
		DocumentoCifrado: f.DocumentoCifrado,
		PruebaFirmaGrupo: f.PruebaFirmaGrupo,
		HashDocumento:    hashDoc,
		Posicion:         posicion,
		HashAnterior:     anterior,
		HashBloque:       HashBloque(hashDoc, f.PruebaFirmaGrupo, anterior),
		CreadoEn:         r.reloj(),
	}
	r.orden = append(r.orden, f.ID)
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

// Listar devuelve los fallos más recientes (hasta `limite`), del más reciente al
// más antiguo. Vista pública: sin identidad del emisor (SEC-12).
func (r *RepositorioMemoria) Listar(_ context.Context, limite int) ([]FalloAlmacenado, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limite <= 0 || limite > len(r.orden) {
		limite = len(r.orden)
	}
	out := make([]FalloAlmacenado, 0, limite)
	for i := len(r.orden) - 1; i >= 0 && len(out) < limite; i-- {
		out = append(out, r.fallos[r.orden[i]])
	}
	return out, nil
}

// VerificarLedger recorre el ledger en orden y comprueba su continuidad
// criptográfica (SEC-24).
func (r *RepositorioMemoria) VerificarLedger(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	bloques := make([]BloqueLedger, 0, len(r.orden))
	for _, id := range r.orden {
		f := r.fallos[id]
		bloques = append(bloques, BloqueLedger{
			Posicion:      f.Posicion,
			HashDocumento: f.HashDocumento,
			KeyImage:      f.PruebaFirmaGrupo,
			HashAnterior:  f.HashAnterior,
			HashBloque:    f.HashBloque,
		})
	}
	return VerificarCadena(bloques)
}
