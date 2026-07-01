package persistencia

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/domain"
)

// ledgerLockID identifica el lock de aviso transaccional que serializa los
// append al ledger, evitando bifurcaciones de la cadena ante inserciones
// concurrentes.
const ledgerLockID int64 = 0x1ED6FA110

// RepositorioPostgres persiste fallos en PostgreSQL como un ledger encadenado.
// Todas las consultas son parametrizadas (sin concatenación): inmunes a
// inyección SQL.
type RepositorioPostgres struct {
	pool *pgxpool.Pool
}

// NuevoRepositorioPostgres construye el repositorio sobre un pool de conexiones.
// En producción el pool se conecta con el rol de aplicación de mínimo privilegio
// (SELECT/INSERT), nunca con el superusuario.
func NuevoRepositorioPostgres(pool *pgxpool.Pool) *RepositorioPostgres {
	return &RepositorioPostgres{pool: pool}
}

// Guardar inserta el fallo como nuevo bloque del ledger dentro de una
// transacción: toma un lock de aviso, lee el último bloque, calcula
// hash_bloque = HashBloque(hash_documento, prueba, hash_anterior) y lo enlaza
// (SEC-24). No persiste identidad alguna del emisor (SEC-12).
func (r *RepositorioPostgres) Guardar(ctx context.Context, f domain.Fallo) error {
	if err := f.Validar(); err != nil {
		return err
	}
	hashDoc := hashDe(f)

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("persistencia: iniciando transacción: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, ledgerLockID); err != nil {
		return fmt.Errorf("persistencia: bloqueo del ledger: %w", err)
	}

	posicion := int64(1)
	hashAnterior := hashGenesis
	var posUltimo int64
	var hashBloqueUltimo []byte
	err = tx.QueryRow(ctx,
		`SELECT posicion, hash_bloque FROM fallos.fallos
		 WHERE posicion IS NOT NULL ORDER BY posicion DESC LIMIT 1`,
	).Scan(&posUltimo, &hashBloqueUltimo)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// Primer bloque: hashAnterior queda en génesis (ceros).
	case err != nil:
		return fmt.Errorf("persistencia: leyendo el último bloque: %w", err)
	default:
		posicion = posUltimo + 1
		copy(hashAnterior[:], hashBloqueUltimo)
	}

	hashBloque := HashBloque(hashDoc, f.PruebaFirmaGrupo, hashAnterior)
	if _, err := tx.Exec(ctx,
		`INSERT INTO fallos.fallos
		   (id, documento_cifrado, prueba_firma_grupo, hash_documento, posicion, hash_anterior, hash_bloque)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		f.ID, f.DocumentoCifrado, f.PruebaFirmaGrupo, hashDoc[:], posicion, hashAnterior[:], hashBloque[:],
	); err != nil {
		return fmt.Errorf("persistencia: guardando fallo: %w", err)
	}
	return tx.Commit(ctx)
}

// ObtenerPorID consulta un fallo por su identificador, devolviendo documento,
// prueba, hashes del ledger y marca de tiempo (sin identidad).
func (r *RepositorioPostgres) ObtenerPorID(ctx context.Context, id string) (FalloAlmacenado, error) {
	var fa FalloAlmacenado
	var hashDoc, hashAnt, hashBlo []byte
	err := r.pool.QueryRow(ctx,
		`SELECT id, documento_cifrado, prueba_firma_grupo, hash_documento, posicion, hash_anterior, hash_bloque, creado_en
		 FROM fallos.fallos WHERE id = $1`,
		id,
	).Scan(&fa.ID, &fa.DocumentoCifrado, &fa.PruebaFirmaGrupo, &hashDoc, &fa.Posicion, &hashAnt, &hashBlo, &fa.CreadoEn)

	if errors.Is(err, pgx.ErrNoRows) {
		return FalloAlmacenado{}, ErrFalloNoEncontrado
	}
	if err != nil {
		return FalloAlmacenado{}, fmt.Errorf("persistencia: consultando fallo: %w", err)
	}

	copy(fa.HashDocumento[:], hashDoc)
	copy(fa.HashAnterior[:], hashAnt)
	copy(fa.HashBloque[:], hashBlo)
	return fa, nil
}

// Listar devuelve los fallos más recientes (hasta `limite`), del más reciente al
// más antiguo, para la consulta pública. Vista pública: sin identidad (SEC-12).
func (r *RepositorioPostgres) Listar(ctx context.Context, limite int) ([]FalloAlmacenado, error) {
	if limite <= 0 || limite > 500 {
		limite = 100
	}
	filas, err := r.pool.Query(ctx,
		`SELECT id, documento_cifrado, prueba_firma_grupo, hash_documento, posicion, hash_anterior, hash_bloque, creado_en
		 FROM fallos.fallos WHERE posicion IS NOT NULL ORDER BY posicion DESC LIMIT $1`,
		limite)
	if err != nil {
		return nil, fmt.Errorf("persistencia: listando fallos: %w", err)
	}
	defer filas.Close()

	var out []FalloAlmacenado
	for filas.Next() {
		var fa FalloAlmacenado
		var hashDoc, hashAnt, hashBlo []byte
		if err := filas.Scan(&fa.ID, &fa.DocumentoCifrado, &fa.PruebaFirmaGrupo, &hashDoc, &fa.Posicion, &hashAnt, &hashBlo, &fa.CreadoEn); err != nil {
			return nil, fmt.Errorf("persistencia: leyendo fallo: %w", err)
		}
		copy(fa.HashDocumento[:], hashDoc)
		copy(fa.HashAnterior[:], hashAnt)
		copy(fa.HashBloque[:], hashBlo)
		out = append(out, fa)
	}
	if err := filas.Err(); err != nil {
		return nil, fmt.Errorf("persistencia: recorriendo fallos: %w", err)
	}
	return out, nil
}

// VerificarIntegridad recorre el ledger en orden de posición y, en una sola
// pasada, recalcula el hash de cada documento contrastándolo con el original
// (SEC-22) y comprueba la continuidad de la cadena (SEC-24). No muta la tabla
// (append-only): produce un reporte con los fallos comprometidos.
func (r *RepositorioPostgres) VerificarIntegridad(ctx context.Context) (ReporteIntegridad, error) {
	filas, err := r.pool.Query(ctx,
		`SELECT id, documento_cifrado, prueba_firma_grupo, hash_documento, posicion, hash_anterior, hash_bloque
		 FROM fallos.fallos WHERE posicion IS NOT NULL ORDER BY posicion ASC`)
	if err != nil {
		return ReporteIntegridad{}, fmt.Errorf("persistencia: leyendo el ledger para integridad: %w", err)
	}
	defer filas.Close()

	rep := ReporteIntegridad{CadenaIntegra: true}
	var bloques []BloqueLedger
	for filas.Next() {
		var id string
		var doc, prueba, hashDoc, hashAnt, hashBlo []byte
		var posicion int64
		if err := filas.Scan(&id, &doc, &prueba, &hashDoc, &posicion, &hashAnt, &hashBlo); err != nil {
			return ReporteIntegridad{}, fmt.Errorf("persistencia: leyendo fallo para integridad: %w", err)
		}
		rep.Revisados++

		var original [32]byte
		copy(original[:], hashDoc)
		if actual := crypto.HashDocumento(doc); actual != original {
			rep.Comprometidos = append(rep.Comprometidos, Discrepancia{
				ID:              id,
				HashOriginal:    original,
				HashRecalculado: actual,
			})
		}

		var b BloqueLedger
		b.Posicion = posicion
		b.KeyImage = prueba
		copy(b.HashDocumento[:], hashDoc)
		copy(b.HashAnterior[:], hashAnt)
		copy(b.HashBloque[:], hashBlo)
		bloques = append(bloques, b)
	}
	if err := filas.Err(); err != nil {
		return ReporteIntegridad{}, fmt.Errorf("persistencia: recorriendo el ledger para integridad: %w", err)
	}
	if err := VerificarCadena(bloques); err != nil {
		rep.CadenaIntegra = false
	}
	return rep, nil
}

// VerificarLedger recorre todo el ledger en orden de posición y comprueba su
// continuidad criptográfica (SEC-24). Devuelve ErrCadenaRota si algún bloque
// histórico fue alterado.
func (r *RepositorioPostgres) VerificarLedger(ctx context.Context) error {
	filas, err := r.pool.Query(ctx,
		`SELECT posicion, hash_documento, prueba_firma_grupo, hash_anterior, hash_bloque
		 FROM fallos.fallos WHERE posicion IS NOT NULL ORDER BY posicion ASC`)
	if err != nil {
		return fmt.Errorf("persistencia: leyendo el ledger: %w", err)
	}
	defer filas.Close()

	var bloques []BloqueLedger
	for filas.Next() {
		var b BloqueLedger
		var hashDoc, hashAnt, hashBlo []byte
		if err := filas.Scan(&b.Posicion, &hashDoc, &b.KeyImage, &hashAnt, &hashBlo); err != nil {
			return fmt.Errorf("persistencia: leyendo bloque: %w", err)
		}
		copy(b.HashDocumento[:], hashDoc)
		copy(b.HashAnterior[:], hashAnt)
		copy(b.HashBloque[:], hashBlo)
		bloques = append(bloques, b)
	}
	if err := filas.Err(); err != nil {
		return fmt.Errorf("persistencia: recorriendo el ledger: %w", err)
	}
	return VerificarCadena(bloques)
}
