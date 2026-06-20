package persistencia

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/domain"
)

// RepositorioPostgres persiste fallos en PostgreSQL. Todas las consultas son
// parametrizadas (sin concatenación de cadenas): inmunes a inyección SQL.
type RepositorioPostgres struct {
	pool *pgxpool.Pool
}

// NuevoRepositorioPostgres construye el repositorio sobre un pool de conexiones.
func NuevoRepositorioPostgres(pool *pgxpool.Pool) *RepositorioPostgres {
	return &RepositorioPostgres{pool: pool}
}

// Guardar inserta el fallo y su hash de integridad. No persiste identidad alguna
// del emisor (la tabla no tiene columnas para ello, SEC-12).
func (r *RepositorioPostgres) Guardar(ctx context.Context, f domain.Fallo) error {
	if err := f.Validar(); err != nil {
		return err
	}
	h := hashDe(f)
	_, err := r.pool.Exec(ctx,
		`INSERT INTO fallos.fallos (id, documento_cifrado, prueba_firma_grupo, hash_documento)
		 VALUES ($1, $2, $3, $4)`,
		f.ID, f.DocumentoCifrado, f.PruebaFirmaGrupo, h[:],
	)
	if err != nil {
		return fmt.Errorf("persistencia: guardando fallo: %w", err)
	}
	return nil
}

// ObtenerPorID consulta un fallo por su identificador, devolviendo solo
// documento, prueba, hash y marca de tiempo (sin identidad).
func (r *RepositorioPostgres) ObtenerPorID(ctx context.Context, id string) (FalloAlmacenado, error) {
	var fa FalloAlmacenado
	var hash []byte
	err := r.pool.QueryRow(ctx,
		`SELECT id, documento_cifrado, prueba_firma_grupo, hash_documento, creado_en
		 FROM fallos.fallos WHERE id = $1`,
		id,
	).Scan(&fa.ID, &fa.DocumentoCifrado, &fa.PruebaFirmaGrupo, &hash, &fa.CreadoEn)

	if errors.Is(err, pgx.ErrNoRows) {
		return FalloAlmacenado{}, ErrFalloNoEncontrado
	}
	if err != nil {
		return FalloAlmacenado{}, fmt.Errorf("persistencia: consultando fallo: %w", err)
	}

	if len(hash) != len(fa.HashDocumento) {
		return FalloAlmacenado{}, fmt.Errorf("persistencia: hash de longitud inesperada (%d bytes)", len(hash))
	}
	copy(fa.HashDocumento[:], hash)
	return fa, nil
}
