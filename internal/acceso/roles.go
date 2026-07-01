package acceso

import (
	"errors"
	"sort"
)

// Errores de autorización por rol.
var (
	// ErrNoAutorizado indica que el rol no tiene permitida la función solicitada.
	ErrNoAutorizado = errors.New("acceso: el rol no está autorizado para esta función")
	// ErrRolDesconocido indica que el rol indicado no existe.
	ErrRolDesconocido = errors.New("acceso: rol desconocido")
)

// Rol es un rol de seguridad diferenciado del sistema (RF-01, FMT_SMR.1).
type Rol string

const (
	RolJuez            Rol = "juez"
	RolSecretario      Rol = "secretario"
	RolAuditor         Rol = "auditor"
	RolAdministrador   Rol = "administrador"
	RolOperadorTecnico Rol = "operador_tecnico"
)

// Funcion es una capacidad protegida que un rol puede o no ejercer.
type Funcion string

const (
	// Exclusivas del juez.
	FuncEmitirFallo         Funcion = "emitir_fallo"
	FuncFirmarFallo         Funcion = "firmar_fallo"
	FuncConsultarExpediente Funcion = "consultar_expediente"
	// Exclusiva del secretario: crear y asignar causas. Separación de funciones:
	// quien reparte los casos NO juzga ni se autoasigna (SEC-01/SEC-06).
	FuncGestionarExpedientes Funcion = "gestionar_expedientes"
	// Exclusivas del auditor.
	FuncConsultarLogs    Funcion = "consultar_logs"
	FuncRevisarAuditoria Funcion = "revisar_auditoria"
	// Exclusivas del administrador.
	FuncGestionarUsuarios Funcion = "gestionar_usuarios"
	FuncGestionarRoles    Funcion = "gestionar_roles"
	// Poder INICIAR una solicitud de cambio crítico (desactivar anonimato,
	// cifrado o inmutabilidad). Tener esta función NO basta para ejecutarlo: la
	// operación sigue requiriendo aprobación multifirma m-de-n (SEC-30).
	FuncSolicitarCambioCritico Funcion = "solicitar_cambio_critico"
	// Exclusivas del operador técnico (operación, sin poderes judiciales ni de
	// auditoría ni de configuración de seguridad).
	FuncOperarInfraestructura Funcion = "operar_infraestructura"
	FuncVerEstadoSistema      Funcion = "ver_estado_sistema"
)

// permisosPorRol define, con privilegio mínimo y funciones disjuntas, qué puede
// ejercer cada rol. La separación secretario/juez/auditor/administrador/operador
// es deliberada: ningún rol acumula poderes de otro (el secretario asigna causas
// pero no juzga; el juez juzga pero no se autoasigna).
var permisosPorRol = map[Rol]map[Funcion]bool{
	RolJuez: {
		FuncEmitirFallo:         true,
		FuncFirmarFallo:         true,
		FuncConsultarExpediente: true,
	},
	RolSecretario: {
		FuncGestionarExpedientes: true,
	},
	RolAuditor: {
		FuncConsultarLogs:    true,
		FuncRevisarAuditoria: true,
	},
	RolAdministrador: {
		FuncGestionarUsuarios:      true,
		FuncGestionarRoles:         true,
		FuncSolicitarCambioCritico: true,
	},
	RolOperadorTecnico: {
		FuncOperarInfraestructura: true,
		FuncVerEstadoSistema:      true,
	},
}

// Puede indica si el rol tiene permitida la función. Deniega por defecto: un rol
// o función desconocidos devuelven false.
func Puede(rol Rol, funcion Funcion) bool {
	return permisosPorRol[rol][funcion]
}

// Autorizar devuelve nil si el rol puede ejercer la función, o ErrNoAutorizado
// en caso contrario (RF-01, criterio 2: bloquea el acceso a funciones de otro
// rol).
func Autorizar(rol Rol, funcion Funcion) error {
	if !Puede(rol, funcion) {
		return ErrNoAutorizado
	}
	return nil
}

// FuncionesDe devuelve, en orden estable, las funciones permitidas para el rol,
// de modo que la sesión cargue únicamente esas (RF-01, criterio 1).
func FuncionesDe(rol Rol) []Funcion {
	permisos := permisosPorRol[rol]
	funciones := make([]Funcion, 0, len(permisos))
	for f := range permisos {
		funciones = append(funciones, f)
	}
	sort.Slice(funciones, func(i, j int) bool { return funciones[i] < funciones[j] })
	return funciones
}

func rolValido(rol Rol) bool {
	_, ok := permisosPorRol[rol]
	return ok
}

// AlmacenRoles persiste la asignación de roles por sujeto. La implementación
// concreta (base/Padrón) la provee el gateway.
type AlmacenRoles interface {
	RolDe(sujeto string) (Rol, bool)
	AsignarRol(sujeto string, rol Rol)
}

// AuditorRoles registra los cambios de rol en la auditoría.
type AuditorRoles interface {
	RegistrarCambioRol(sujeto string, rolAnterior, rolNuevo Rol)
}

// GestorRoles administra la asignación de roles dejando traza de auditoría.
type GestorRoles struct {
	almacen AlmacenRoles
	auditor AuditorRoles
}

// NuevoGestorRoles construye el gestor sobre el almacén y el auditor dados.
func NuevoGestorRoles(almacen AlmacenRoles, auditor AuditorRoles) *GestorRoles {
	return &GestorRoles{almacen: almacen, auditor: auditor}
}

// CambiarRol cambia el rol de un sujeto. Solo un actor con la función
// gestionar_roles puede hacerlo (separación de funciones); el cambio se registra
// en auditoría (RF-01, criterio 3). Devuelve ErrNoAutorizado si el actor no
// puede gestionar roles, o ErrRolDesconocido si el nuevo rol no existe.
func (g *GestorRoles) CambiarRol(rolActor Rol, sujeto string, nuevoRol Rol) error {
	if !Puede(rolActor, FuncGestionarRoles) {
		return ErrNoAutorizado
	}
	if !rolValido(nuevoRol) {
		return ErrRolDesconocido
	}
	anterior, _ := g.almacen.RolDe(sujeto)
	g.almacen.AsignarRol(sujeto, nuevoRol)
	g.auditor.RegistrarCambioRol(sujeto, anterior, nuevoRol)
	return nil
}
