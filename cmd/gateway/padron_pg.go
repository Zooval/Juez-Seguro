package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/cifrado"
	"juezseguro/core/internal/expedientes"
)

// Adaptadores PostgreSQL de los puertos del gateway (Padrón, roles y
// expedientes). Sustituyen a los adaptadores en memoria cuando se configura
// GATEWAY_PADRON_DSN: el provisioning de cuentas, los roles y las causas
// SOBREVIVEN a los reinicios (el sistema deja de ser efímero).
//
// Los puertos no devuelven error (los definió el dominio pensando en memoria),
// así que estos adaptadores FALLAN CERRADO: ante un error de la base, la
// consulta responde "no está registrado" / "sin rol" / "sin expediente"
// (denegación por defecto) y el error queda en el log. Todas las consultas son
// parametrizadas: inmunes a inyección SQL.

// tiempoConsultaPadron acota cada consulta al Padrón.
const tiempoConsultaPadron = 5 * time.Second

func contextoPadron() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), tiempoConsultaPadron)
}

// padronPG implementa identidad.RepositorioIdentidad y AltaCuentas.
type padronPG struct {
	pool *pgxpool.Pool
}

func nuevoPadronPG(pool *pgxpool.Pool) *padronPG { return &padronPG{pool: pool} }

// EstaRegistrado consulta el Padrón persistente. Un fallo de la base deniega
// (falla cerrada) y se registra.
func (p *padronPG) EstaRegistrado(identificador string) bool {
	ctx, cancel := contextoPadron()
	defer cancel()
	var existe bool
	err := p.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM padron.cuentas WHERE identificador = $1)`,
		identificador,
	).Scan(&existe)
	if err != nil {
		log.Printf("gateway: consultando el padrón: %v (denegado por defecto)", err)
		return false
	}
	return existe
}

// Registrar da de alta la identidad (provisioning). Idempotente.
func (p *padronPG) Registrar(identificador string) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := p.pool.Exec(ctx,
		`INSERT INTO padron.cuentas (identificador) VALUES ($1) ON CONFLICT DO NOTHING`,
		identificador,
	); err != nil {
		log.Printf("gateway: registrando cuenta en el padrón: %v", err)
	}
}

// Eliminar retira la identidad del Padrón (des-provisioning). Idempotente.
func (p *padronPG) Eliminar(identificador string) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := p.pool.Exec(ctx,
		`DELETE FROM padron.cuentas WHERE identificador = $1`, identificador,
	); err != nil {
		log.Printf("gateway: eliminando cuenta del padrón: %v", err)
	}
}

// Vacio indica si el Padrón no tiene ninguna cuenta (bootstrap de génesis).
func (p *padronPG) Vacio() (bool, error) {
	ctx, cancel := contextoPadron()
	defer cancel()
	var existe bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM padron.cuentas)`).Scan(&existe); err != nil {
		return false, err
	}
	return !existe, nil
}

// rolesPG implementa acceso.AlmacenRoles.
type rolesPG struct {
	pool *pgxpool.Pool
}

func nuevoRolesPG(pool *pgxpool.Pool) *rolesPG { return &rolesPG{pool: pool} }

// RolDe devuelve el rol vigente del sujeto; error de base = sin rol (falla
// cerrada: sin rol no se autoriza ninguna función).
func (r *rolesPG) RolDe(sujeto string) (acceso.Rol, bool) {
	ctx, cancel := contextoPadron()
	defer cancel()
	var rol string
	err := r.pool.QueryRow(ctx,
		`SELECT rol FROM padron.roles WHERE identificador = $1`, sujeto,
	).Scan(&rol)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false
	}
	if err != nil {
		log.Printf("gateway: consultando rol: %v (denegado por defecto)", err)
		return "", false
	}
	return acceso.Rol(rol), true
}

// AsignarRol fija el rol vigente (upsert). La traza del cambio la deja
// GestorRoles en la auditoría; aquí solo el estado actual.
func (r *rolesPG) AsignarRol(sujeto string, rol acceso.Rol) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := r.pool.Exec(ctx,
		`INSERT INTO padron.roles (identificador, rol) VALUES ($1, $2)
		 ON CONFLICT (identificador) DO UPDATE SET rol = EXCLUDED.rol, actualizado_en = now()`,
		sujeto, string(rol),
	); err != nil {
		log.Printf("gateway: asignando rol: %v", err)
	}
}

// QuitarRol retira el rol vigente del sujeto (baja). Idempotente; un error de
// base queda en el log (el estado de denegación por defecto no cambia: sin fila
// no hay rol).
func (r *rolesPG) QuitarRol(sujeto string) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := r.pool.Exec(ctx,
		`DELETE FROM padron.roles WHERE identificador = $1`, sujeto,
	); err != nil {
		log.Printf("gateway: quitando rol: %v", err)
	}
}

// expedientesPG implementa AlmacenExpedientes y GestionExpedientes.
type expedientesPG struct {
	pool *pgxpool.Pool
}

func nuevoExpedientesPG(pool *pgxpool.Pool) *expedientesPG { return &expedientesPG{pool: pool} }

const columnasExpediente = `id, numero, tipo, delito, fiscalia, procesado, defensor, victima,
	acusacion, hechos, pruebas, juez_asignado, nivel, estado, creado_en`

// escanearExpediente arma el modelo de dominio desde una fila.
func escanearExpediente(fila pgx.Row) (expedientes.Expediente, error) {
	var e expedientes.Expediente
	var pruebasJSON []byte
	var nivel int
	var estado string
	if err := fila.Scan(
		&e.ID, &e.Numero, &e.Tipo, &e.Delito,
		&e.Partes.Fiscalia, &e.Partes.Procesado, &e.Partes.Defensor, &e.Partes.Victima,
		&e.Acusacion, &e.Hechos, &pruebasJSON, &e.JuezAsignado, &nivel, &estado, &e.CreadoEn,
	); err != nil {
		return expedientes.Expediente{}, err
	}
	if err := json.Unmarshal(pruebasJSON, &e.Pruebas); err != nil {
		return expedientes.Expediente{}, err
	}
	e.NivelRequerido = expedientes.NivelAutorizacion(nivel)
	e.Estado = expedientes.EstadoExpediente(estado)
	return e, nil
}

// Expediente resuelve una causa por su identificador (SEC-06).
func (x *expedientesPG) Expediente(id string) (expedientes.Expediente, bool) {
	ctx, cancel := contextoPadron()
	defer cancel()
	e, err := escanearExpediente(x.pool.QueryRow(ctx,
		`SELECT `+columnasExpediente+` FROM padron.expedientes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return expedientes.Expediente{}, false
	}
	if err != nil {
		log.Printf("gateway: consultando expediente: %v (denegado por defecto)", err)
		return expedientes.Expediente{}, false
	}
	return e, true
}

// NivelDe devuelve la habilitación del sujeto; sin fila (o error) = nivel
// público, la denegación por defecto de SEC-06.
func (x *expedientesPG) NivelDe(sujeto string) expedientes.NivelAutorizacion {
	ctx, cancel := contextoPadron()
	defer cancel()
	var nivel int
	err := x.pool.QueryRow(ctx,
		`SELECT nivel FROM padron.jueces WHERE identificador = $1`, sujeto,
	).Scan(&nivel)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			log.Printf("gateway: consultando nivel: %v (público por defecto)", err)
		}
		return expedientes.NivelPublico
	}
	return expedientes.NivelAutorizacion(nivel)
}

// Crear inserta la causa ya asignada. Devuelve errExpedienteDuplicado si el
// identificador ya existe.
func (x *expedientesPG) Crear(exp expedientes.Expediente) error {
	ctx, cancel := contextoPadron()
	defer cancel()
	pruebasJSON, err := json.Marshal(exp.Pruebas)
	if err != nil {
		return err
	}
	if exp.Pruebas == nil {
		pruebasJSON = []byte("[]")
	}
	_, err = x.pool.Exec(ctx,
		`INSERT INTO padron.expedientes
		   (id, numero, tipo, delito, fiscalia, procesado, defensor, victima,
		    acusacion, hechos, pruebas, juez_asignado, nivel, estado, creado_en)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		exp.ID, exp.Numero, exp.Tipo, exp.Delito,
		exp.Partes.Fiscalia, exp.Partes.Procesado, exp.Partes.Defensor, exp.Partes.Victima,
		exp.Acusacion, exp.Hechos, pruebasJSON, exp.JuezAsignado,
		int(exp.NivelRequerido), string(exp.Estado), exp.CreadoEn,
	)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return errExpedienteDuplicado
	}
	return err
}

// DeJuez lista las causas asignadas al juez, en orden estable por ID.
func (x *expedientesPG) DeJuez(sujeto string) []expedientes.Expediente {
	ctx, cancel := contextoPadron()
	defer cancel()
	filas, err := x.pool.Query(ctx,
		`SELECT `+columnasExpediente+` FROM padron.expedientes
		 WHERE juez_asignado = $1 ORDER BY id`, sujeto)
	if err != nil {
		log.Printf("gateway: listando expedientes del juez: %v", err)
		return nil
	}
	defer filas.Close()
	var lista []expedientes.Expediente
	for filas.Next() {
		e, err := escanearExpediente(filas)
		if err != nil {
			log.Printf("gateway: leyendo expediente: %v", err)
			return nil
		}
		lista = append(lista, e)
	}
	if err := filas.Err(); err != nil {
		log.Printf("gateway: recorriendo expedientes: %v", err)
		return nil
	}
	return lista
}

// Recientes lista las últimas causas ingresadas (más nuevas primero).
func (x *expedientesPG) Recientes(limite int) []expedientes.Expediente {
	ctx, cancel := contextoPadron()
	defer cancel()
	if limite <= 0 {
		limite = 50
	}
	filas, err := x.pool.Query(ctx,
		`SELECT `+columnasExpediente+` FROM padron.expedientes
		 ORDER BY creado_en DESC LIMIT $1`, limite)
	if err != nil {
		log.Printf("gateway: listando causas recientes: %v", err)
		return nil
	}
	defer filas.Close()
	var lista []expedientes.Expediente
	for filas.Next() {
		e, err := escanearExpediente(filas)
		if err != nil {
			log.Printf("gateway: leyendo causa reciente: %v", err)
			return nil
		}
		lista = append(lista, e)
	}
	if err := filas.Err(); err != nil {
		log.Printf("gateway: recorriendo causas recientes: %v", err)
		return nil
	}
	return lista
}

// JuecesElegibles devuelve los jueces habilitados para el nivel (candidatos del
// sorteo), en orden estable.
func (x *expedientesPG) JuecesElegibles(nivel expedientes.NivelAutorizacion) []string {
	ctx, cancel := contextoPadron()
	defer cancel()
	filas, err := x.pool.Query(ctx,
		`SELECT identificador FROM padron.jueces WHERE nivel >= $1 ORDER BY identificador`,
		int(nivel))
	if err != nil {
		log.Printf("gateway: consultando jueces elegibles: %v", err)
		return nil
	}
	defer filas.Close()
	var elegibles []string
	for filas.Next() {
		var j string
		if err := filas.Scan(&j); err != nil {
			log.Printf("gateway: leyendo juez elegible: %v", err)
			return nil
		}
		elegibles = append(elegibles, j)
	}
	if err := filas.Err(); err != nil {
		log.Printf("gateway: recorriendo jueces: %v", err)
		return nil
	}
	return elegibles
}

// RegistrarJuez inscribe (o actualiza) la habilitación de nivel del juez.
func (x *expedientesPG) RegistrarJuez(sujeto string, nivel expedientes.NivelAutorizacion) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := x.pool.Exec(ctx,
		`INSERT INTO padron.jueces (identificador, nivel) VALUES ($1, $2)
		 ON CONFLICT (identificador) DO UPDATE SET nivel = EXCLUDED.nivel`,
		sujeto, int(nivel),
	); err != nil {
		log.Printf("gateway: registrando juez: %v", err)
	}
}

// QuitarJuez retira al juez del padrón de habilitaciones (baja): deja de ser
// elegible para sorteos y pierde su nivel de acceso (SEC-06). Idempotente.
func (x *expedientesPG) QuitarJuez(sujeto string) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := x.pool.Exec(ctx,
		`DELETE FROM padron.jueces WHERE identificador = $1`, sujeto,
	); err != nil {
		log.Printf("gateway: quitando juez: %v", err)
	}
}

// Reasignar cambia el juez asignado de una causa (re-sorteo tras una baja).
func (x *expedientesPG) Reasignar(id string, nuevoJuez string) error {
	ctx, cancel := contextoPadron()
	defer cancel()
	etiqueta, err := x.pool.Exec(ctx,
		`UPDATE padron.expedientes SET juez_asignado = $2 WHERE id = $1`,
		id, nuevoJuez,
	)
	if err != nil {
		return err
	}
	if etiqueta.RowsAffected() == 0 {
		return errors.New("gateway: expediente inexistente")
	}
	return nil
}

// mensajesPG implementa AlmacenMensajes con cifrado en reposo: el texto se
// guarda como AES-256-GCM (clave GATEWAY_CLAVE_MENSAJES); un vuelco de la base
// no expone el contenido de los hilos. La tabla se crea de forma perezosa
// (CREATE TABLE IF NOT EXISTS) para que el despliegue sobre un volumen ya
// migrado no requiera intervención manual.
type mensajesPG struct {
	pool     *pgxpool.Pool
	cifrador *cifrado.Cifrador
}

func nuevoMensajesPG(pool *pgxpool.Pool, c *cifrado.Cifrador) (*mensajesPG, error) {
	ctx, cancel := contextoPadron()
	defer cancel()
	if _, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS padron.mensajes (
			id            BIGSERIAL PRIMARY KEY,
			expediente_id TEXT        NOT NULL,
			remitente     TEXT        NOT NULL,
			cuerpo        BYTEA       NOT NULL,
			creado_en     TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx,
		`CREATE INDEX IF NOT EXISTS mensajes_expediente ON padron.mensajes (expediente_id, id)`); err != nil {
		return nil, err
	}
	return &mensajesPG{pool: pool, cifrador: c}, nil
}

func (m *mensajesPG) Guardar(msg MensajeCausa) error {
	cuerpo, err := m.cifrador.Cifrar([]byte(msg.Texto))
	if err != nil {
		return err
	}
	ctx, cancel := contextoPadron()
	defer cancel()
	_, err = m.pool.Exec(ctx,
		`INSERT INTO padron.mensajes (expediente_id, remitente, cuerpo, creado_en)
		 VALUES ($1, $2, $3, $4)`,
		msg.ExpedienteID, msg.Remitente, cuerpo, msg.EnviadoEn,
	)
	return err
}

func (m *mensajesPG) DeCausa(expedienteID string, limite int) ([]MensajeCausa, error) {
	ctx, cancel := contextoPadron()
	defer cancel()
	filas, err := m.pool.Query(ctx,
		`SELECT remitente, cuerpo, creado_en FROM (
		   SELECT remitente, cuerpo, creado_en, id FROM padron.mensajes
		    WHERE expediente_id = $1 ORDER BY id DESC LIMIT $2
		 ) ultimos ORDER BY id ASC`,
		expedienteID, limite)
	if err != nil {
		return nil, err
	}
	defer filas.Close()
	var lista []MensajeCausa
	for filas.Next() {
		var msg MensajeCausa
		var cuerpo []byte
		if err := filas.Scan(&msg.Remitente, &cuerpo, &msg.EnviadoEn); err != nil {
			return nil, err
		}
		texto, err := m.cifrador.Descifrar(cuerpo)
		if err != nil {
			// Falla cerrada por mensaje: un registro ilegible (clave rotada o
			// dato alterado) se omite y queda en el log, sin tumbar el hilo.
			log.Printf("gateway: mensaje ilegible en la causa %s: %v", expedienteID, err)
			continue
		}
		msg.ExpedienteID = expedienteID
		msg.Texto = string(texto)
		lista = append(lista, msg)
	}
	return lista, filas.Err()
}

// MarcarResuelto cierra el ciclo de la causa (pendiente → resuelto) cuando el
// juez emite su sentencia.
func (x *expedientesPG) MarcarResuelto(id string) error {
	ctx, cancel := contextoPadron()
	defer cancel()
	etiqueta, err := x.pool.Exec(ctx,
		`UPDATE padron.expedientes SET estado = $2 WHERE id = $1`,
		id, string(expedientes.EstadoResuelto),
	)
	if err != nil {
		return err
	}
	if etiqueta.RowsAffected() == 0 {
		return errors.New("gateway: expediente inexistente")
	}
	return nil
}
