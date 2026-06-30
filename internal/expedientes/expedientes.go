// Package expedientes implementa el control de acceso a expedientes judiciales.
//
// SEC-06 — Acceso restringido a expedientes. Criterio de aceptación (FDP_ACF.1):
//
//	Dado un usuario sin permisos, cuando intente consultar un expediente
//	restringido, entonces el acceso debe ser denegado. Dado un juez autorizado,
//	cuando acceda a un expediente asignado, entonces podrá visualizarlo según su
//	nivel de autorización.
//
// La decisión combina tres comprobaciones, en orden y con denegación por defecto:
//  1. el rol del solicitante debe poder consultar expedientes (RBAC, SEC-01);
//  2. el expediente debe estar asignado al solicitante;
//  3. el nivel de autorización del solicitante debe alcanzar el del expediente.
//
// Lógica pura (regla §7.4): sin I/O; el almacén de expedientes y la sesión los
// inyecta la capa de red (gateway).
package expedientes

import (
	"errors"
	"time"

	"juezseguro/core/internal/acceso"
)

// NivelAutorizacion es el nivel de clasificación de un expediente y, a la vez, la
// habilitación del juez. Está ordenado: un nivel mayor incluye a los menores.
type NivelAutorizacion int

const (
	NivelPublico NivelAutorizacion = iota
	NivelReservado
	NivelSecreto
)

// Errores de autorización de SEC-06. Todos derivan en denegación de acceso; se
// distinguen para auditoría, no para revelar detalles al solicitante.
var (
	ErrSinPermiso        = errors.New("expedientes: el rol no puede consultar expedientes")
	ErrNoAsignado        = errors.New("expedientes: el expediente no está asignado al solicitante")
	ErrNivelInsuficiente = errors.New("expedientes: nivel de autorización insuficiente")
)

// EstadoExpediente refleja el punto del ciclo de vida de la causa.
type EstadoExpediente string

const (
	// EstadoPendiente: asignado a un juez, aún sin sentencia.
	EstadoPendiente EstadoExpediente = "pendiente"
	// EstadoResuelto: el juez ya dictó y firmó la sentencia.
	EstadoResuelto EstadoExpediente = "resuelto"
)

// Partes identifica a los intervinientes de la causa penal (modelo COIP). No
// incluye al juez: el anonimato del emisor se preserva por diseño (la identidad
// del juez nunca se embebe en el expediente público ni en la sentencia).
type Partes struct {
	Fiscalia  string // fiscal a cargo
	Procesado string // persona procesada
	Defensor  string // defensa (público o privado)
	Victima   string // ofendido / víctima
}

// Expediente es una causa con su juez asignado y el nivel mínimo requerido para
// visualizarla (SEC-06), más el contenido de la causa penal que el juez debe
// revisar antes de dictar sentencia. Los campos de control de acceso
// (JuezAsignado, NivelRequerido) son los que consume Autorizar; el resto es
// contenido de la causa.
type Expediente struct {
	ID             string
	Numero         string // número de causa legible, p. ej. "2026-00042"
	Tipo           string // tipo de proceso, p. ej. "penal"
	Delito         string // tipo penal imputado (artículo COIP)
	Partes         Partes
	Acusacion      string   // cargos / dictamen acusatorio de la Fiscalía
	Hechos         string   // relación de los hechos
	Pruebas        []string // elementos de convicción (pericias, testimonios, documentos)
	JuezAsignado   string
	NivelRequerido NivelAutorizacion
	Estado         EstadoExpediente
	CreadoEn       time.Time
}

// Solicitante es quien intenta consultar: su identidad, su rol (SEC-01) y su
// nivel de habilitación.
type Solicitante struct {
	Sujeto string
	Rol    acceso.Rol
	Nivel  NivelAutorizacion
}

// Autorizar aplica SEC-06. Devuelve nil si el solicitante puede ver el
// expediente, o el motivo (denegación) en caso contrario. Deniega por defecto.
func Autorizar(exp Expediente, sol Solicitante) error {
	if !acceso.Puede(sol.Rol, acceso.FuncConsultarExpediente) {
		return ErrSinPermiso
	}
	if exp.JuezAsignado != sol.Sujeto {
		return ErrNoAsignado
	}
	if sol.Nivel < exp.NivelRequerido {
		return ErrNivelInsuficiente
	}
	return nil
}
