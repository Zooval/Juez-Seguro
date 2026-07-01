package persistencia

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/domain"
)

// RepositorioAuditoriaPostgres persiste eventos en la base de AUDITORÍA, una
// instancia PostgreSQL físicamente aislada de la de fallos (subred, certificados
// y credenciales propias; regla §2). Se conecta con el rol de aplicación de
// mínimo privilegio (SELECT/INSERT), nunca con el superusuario: ni siquiera el
// servicio puede actualizar o borrar un evento (append-only, refuerzo de SEC-21).
// Todas las consultas son parametrizadas: inmunes a inyección SQL.
type RepositorioAuditoriaPostgres struct {
	pool *pgxpool.Pool
}

// NuevoRepositorioAuditoriaPostgres construye el repositorio sobre un pool de
// conexiones a la base de auditoría.
func NuevoRepositorioAuditoriaPostgres(pool *pgxpool.Pool) *RepositorioAuditoriaPostgres {
	return &RepositorioAuditoriaPostgres{pool: pool}
}

// Registrar inserta el evento en la base de auditoría. La inserción es idempotente
// frente a redentregas de NATS: si la referencia ya tiene evento, ON CONFLICT DO
// NOTHING lo ignora sin error y sin duplicar (no requiere privilegio de UPDATE).
func (r *RepositorioAuditoriaPostgres) Registrar(ctx context.Context, referencia string, reg domain.RegistroAuditoria) error {
	if err := validarEntrada(referencia, reg); err != nil {
		return err
	}
	hash := reg.HashDocumento
	// cifrado_identidad se guarda como NULL cuando no viene, para no almacenar un
	// blob vacío indistinguible de "sin identidad adjunta".
	var cifrado []byte
	if len(reg.CifradoIdentidad) > 0 {
		cifrado = reg.CifradoIdentidad
	}
	if _, err := r.pool.Exec(ctx,
		`INSERT INTO auditoria.eventos
		   (referencia, ocurrido_en, hash_documento, resultado, pseudonimo, cifrado_identidad)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (referencia) DO NOTHING`,
		referencia, reg.OcurridoEn, hash[:], string(reg.Resultado), reg.PseudonimoEmisor, cifrado,
	); err != nil {
		return fmt.Errorf("persistencia: registrando evento de auditoría: %w", err)
	}
	return nil
}

// Listar devuelve los eventos más recientes (hasta `limite`), del más reciente al
// más antiguo según su marca de tiempo.
func (r *RepositorioAuditoriaPostgres) Listar(ctx context.Context, limite int) ([]RegistroAlmacenado, error) {
	if limite <= 0 || limite > 500 {
		limite = 100
	}
	filas, err := r.pool.Query(ctx,
		`SELECT referencia, ocurrido_en, hash_documento, resultado, pseudonimo, cifrado_identidad, registrado_en
		 FROM auditoria.eventos ORDER BY ocurrido_en DESC LIMIT $1`,
		limite)
	if err != nil {
		return nil, fmt.Errorf("persistencia: listando eventos de auditoría: %w", err)
	}
	defer filas.Close()

	var out []RegistroAlmacenado
	for filas.Next() {
		var reg RegistroAlmacenado
		var hash []byte
		var resultado string
		if err := filas.Scan(&reg.Referencia, &reg.OcurridoEn, &hash, &resultado, &reg.PseudonimoEmisor, &reg.CifradoIdentidad, &reg.RegistradoEn); err != nil {
			return nil, fmt.Errorf("persistencia: leyendo evento de auditoría: %w", err)
		}
		copy(reg.HashDocumento[:], hash)
		reg.Resultado = domain.ResultadoValidacion(resultado)
		out = append(out, reg)
	}
	if err := filas.Err(); err != nil {
		return nil, fmt.Errorf("persistencia: recorriendo eventos de auditoría: %w", err)
	}
	return out, nil
}
