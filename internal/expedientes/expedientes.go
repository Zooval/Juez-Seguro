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

// Expediente es un expediente restringido con su juez asignado y el nivel mínimo
// requerido para visualizarlo.
type Expediente struct {
	ID             string
	JuezAsignado   string
	NivelRequerido NivelAutorizacion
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
