package main

import (
	"fmt"
	"log"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/auditoria"
)

// registroPG persiste el registro de auditoría CONSULTABLE del gateway (SEC-20)
// en el Padrón, de modo que el historial que ve el auditor SOBREVIVE a los
// reinicios del gateway (antes vivía solo en memoria y se perdía en cada
// despliegue). Es la vista consultable de conveniencia; la bitácora inmutable e
// independiente la mantiene el microservicio ms-auditoria vía NATS.
//
// Satisface auditoria.Registro. Consultas parametrizadas (inmunes a inyección).
type registroPG struct {
	pool *pgxpool.Pool
}

// nuevoRegistroPG crea la tabla de forma perezosa (CREATE TABLE IF NOT EXISTS,
// para que un despliegue sobre un volumen ya migrado no requiera intervención).
func nuevoRegistroPG(pool *pgxpool.Pool) (*registroPG, error) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS padron.auditoria (
			id                BIGSERIAL PRIMARY KEY,
			marca             TIMESTAMPTZ NOT NULL,
			tipo              TEXT NOT NULL,
			sujeto            TEXT NOT NULL,
			estado_validacion TEXT NOT NULL DEFAULT ''
		)`); err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx,
		`CREATE INDEX IF NOT EXISTS auditoria_marca ON padron.auditoria (marca DESC)`); err != nil {
		return nil, err
	}
	return &registroPG{pool: pool}, nil
}

// Registrar persiste un evento. Un error se anota en el log pero no interrumpe
// la operación en curso: la bitácora autoritativa e inmutable es ms-auditoria,
// esta es la vista consultable.
func (r *registroPG) Registrar(e auditoria.Evento) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := r.pool.Exec(ctx,
		`INSERT INTO padron.auditoria (marca, tipo, sujeto, estado_validacion)
		 VALUES ($1, $2, $3, $4)`,
		e.Marca, e.Tipo, e.Sujeto, e.EstadoValidacion,
	); err != nil {
		log.Printf("gateway: registrando evento de auditoría: %v", err)
	}
}

// Consultar aplica el filtro de SEC-20 (rango de fechas, tipo y estado) en la
// base y devuelve del más reciente al más antiguo. Un error devuelve lista
// vacía (falla cerrada: no revela resultados parciales por un fallo).
func (r *registroPG) Consultar(f auditoria.Filtro) []auditoria.Evento {
	ctx, cancel := contextoPadron()
	defer cancel()

	consulta := `SELECT marca, tipo, sujeto, estado_validacion FROM padron.auditoria`
	condiciones := make([]string, 0, 4)
	args := make([]any, 0, 4)
	if !f.Desde.IsZero() {
		args = append(args, f.Desde)
		condiciones = append(condiciones, fmt.Sprintf("marca >= $%d", len(args)))
	}
	if !f.Hasta.IsZero() {
		args = append(args, f.Hasta)
		condiciones = append(condiciones, fmt.Sprintf("marca <= $%d", len(args)))
	}
	if f.Tipo != "" {
		args = append(args, f.Tipo)
		condiciones = append(condiciones, fmt.Sprintf("tipo = $%d", len(args)))
	}
	if f.EstadoValidacion != "" {
		args = append(args, f.EstadoValidacion)
		condiciones = append(condiciones, fmt.Sprintf("estado_validacion = $%d", len(args)))
	}
	if len(condiciones) > 0 {
		consulta += " WHERE " + strings.Join(condiciones, " AND ")
	}
	consulta += " ORDER BY marca DESC LIMIT 1000"

	filas, err := r.pool.Query(ctx, consulta, args...)
	if err != nil {
		log.Printf("gateway: consultando auditoría: %v", err)
		return []auditoria.Evento{}
	}
	defer filas.Close()

	eventos := make([]auditoria.Evento, 0)
	for filas.Next() {
		var e auditoria.Evento
		if err := filas.Scan(&e.Marca, &e.Tipo, &e.Sujeto, &e.EstadoValidacion); err != nil {
			log.Printf("gateway: leyendo evento de auditoría: %v", err)
			return []auditoria.Evento{}
		}
		eventos = append(eventos, e)
	}
	if err := filas.Err(); err != nil {
		log.Printf("gateway: recorriendo auditoría: %v", err)
		return []auditoria.Evento{}
	}
	return eventos
}
