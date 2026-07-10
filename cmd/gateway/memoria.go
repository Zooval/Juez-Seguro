package main

import (
	"errors"
	"log"
	"sort"
	"sync"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/expedientes"
)

// errExpedienteDuplicado indica que ya existe una causa con ese identificador.
var errExpedienteDuplicado = errors.New("gateway: expediente duplicado")

// Adaptadores en memoria de los puertos del gateway. En producción se sustituyen
// por el Padrón real, el KV de nonces de NATS (sección 5) y la auditoría, detrás
// de las mismas interfaces.

// padronMemoria implementa identidad.RepositorioIdentidad.
type padronMemoria struct {
	mu          sync.Mutex
	registrados map[string]bool
}

func (p *padronMemoria) EstaRegistrado(identificador string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.registrados[identificador]
}

func (p *padronMemoria) registrar(identificador string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.registrados == nil {
		p.registrados = make(map[string]bool)
	}
	p.registrados[identificador] = true
}

// Registrar da de alta una identidad en el Padrón (provisioning de cuentas por el
// administrador). Satisface el puerto AltaCuentas del servidor.
func (p *padronMemoria) Registrar(identificador string) {
	p.registrar(identificador)
}

// Eliminar retira la identidad del Padrón (des-provisioning). Satisface el
// puerto BajaCuentas del servidor.
func (p *padronMemoria) Eliminar(identificador string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.registrados, identificador)
}

// noncesMemoria implementa sesion.RegistroNonces (KV de un solo uso).
type noncesMemoria struct {
	mu     sync.Mutex
	vistos map[string]bool
}

func (n *noncesMemoria) RegistrarSiEsNuevo(nonce string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.vistos[nonce] {
		return false
	}
	if n.vistos == nil {
		n.vistos = make(map[string]bool)
	}
	n.vistos[nonce] = true
	return true
}

// rolesMemoria implementa acceso.AlmacenRoles.
type rolesMemoria struct {
	mu    sync.Mutex
	roles map[string]acceso.Rol
}

func (r *rolesMemoria) RolDe(sujeto string) (acceso.Rol, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rol, ok := r.roles[sujeto]
	return rol, ok
}

func (r *rolesMemoria) AsignarRol(sujeto string, rol acceso.Rol) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.roles == nil {
		r.roles = make(map[string]acceso.Rol)
	}
	r.roles[sujeto] = rol
}

// QuitarRol retira el rol vigente del sujeto (baja). Sin rol, ninguna función
// se autoriza (denegación por defecto). Satisface el puerto BajaRoles.
func (r *rolesMemoria) QuitarRol(sujeto string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.roles, sujeto)
}

// sinkLog implementa sesion.SinkEventos y acceso.SinkAlertas registrando en el
// log. En producción se sustituye por el subsistema de auditoría.
type sinkLog struct{}

func (sinkLog) RegistrarEvento(evento, sujeto string) {
	log.Printf("[evento] %s sujeto=%s", evento, sujeto)
}

func (sinkLog) Alertar(evento, sujeto string) {
	log.Printf("[ALERTA] %s sujeto=%s", evento, sujeto)
}

// sinkAuditoria implementa los mismos puertos que sinkLog pero, además de
// registrar en el log, vuelca cada evento en el registro de auditoría consultable
// (SEC-20), conectando los eventos de sesión (SEC-04) y de bloqueo (SEC-05) con
// la consulta del auditor (SEC-20).
type sinkAuditoria struct {
	registro auditoria.Registro
}

func (s sinkAuditoria) RegistrarEvento(evento, sujeto string) {
	log.Printf("[evento] %s sujeto=%s", evento, sujeto)
	s.registro.Registrar(auditoria.Evento{Marca: time.Now(), Tipo: evento, Sujeto: sujeto})
}

func (s sinkAuditoria) Alertar(evento, sujeto string) {
	log.Printf("[ALERTA] %s sujeto=%s", evento, sujeto)
	s.registro.Registrar(auditoria.Evento{Marca: time.Now(), Tipo: evento, Sujeto: sujeto})
}

// RegistrarCambioRol deja traza auditable de cada asignación/cambio de rol
// (provisioning de cuentas, RF-01 criterio 3). Satisface acceso.AuditorRoles.
func (s sinkAuditoria) RegistrarCambioRol(sujeto string, anterior, nuevo acceso.Rol) {
	log.Printf("[evento] cambio_rol sujeto=%s %s->%s", sujeto, anterior, nuevo)
	s.registro.Registrar(auditoria.Evento{
		Marca:            time.Now(),
		Tipo:             "cambio_rol",
		Sujeto:           sujeto,
		EstadoValidacion: string(nuevo),
	})
}

// expedientesMemoria implementa AlmacenExpedientes y GestionExpedientes (SEC-06 +
// ciclo del expediente). En producción se sustituye por el Padrón de expedientes
// y el de habilitaciones de los jueces (PostgreSQL).
type expedientesMemoria struct {
	mu      sync.Mutex
	exp     map[string]expedientes.Expediente
	niveles map[string]expedientes.NivelAutorizacion
	// jueces es el padrón de jueces habilitados con su nivel, usado para el sorteo
	// de causas (solo jueces son candidatos a recibir asignación).
	jueces map[string]expedientes.NivelAutorizacion
}

func (e *expedientesMemoria) Expediente(id string) (expedientes.Expediente, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	exp, ok := e.exp[id]
	return exp, ok
}

func (e *expedientesMemoria) NivelDe(sujeto string) expedientes.NivelAutorizacion {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.niveles[sujeto] // ausente = NivelPublico (cero), denegación por defecto
}

func (e *expedientesMemoria) registrarExpediente(exp expedientes.Expediente) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.exp == nil {
		e.exp = make(map[string]expedientes.Expediente)
	}
	e.exp[exp.ID] = exp
}

func (e *expedientesMemoria) asignarNivel(sujeto string, nivel expedientes.NivelAutorizacion) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.niveles == nil {
		e.niveles = make(map[string]expedientes.NivelAutorizacion)
	}
	e.niveles[sujeto] = nivel
}

// Crear da de alta una causa ya asignada (la asignación por sorteo la hace el
// handler antes de invocar este método). Satisface GestionExpedientes.
func (e *expedientesMemoria) Crear(exp expedientes.Expediente) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.exp == nil {
		e.exp = make(map[string]expedientes.Expediente)
	}
	if _, existe := e.exp[exp.ID]; existe {
		return errExpedienteDuplicado
	}
	e.exp[exp.ID] = exp
	return nil
}

// DeJuez devuelve las causas asignadas a un juez, en orden estable por ID.
func (e *expedientesMemoria) DeJuez(sujeto string) []expedientes.Expediente {
	e.mu.Lock()
	defer e.mu.Unlock()
	var lista []expedientes.Expediente
	for _, exp := range e.exp {
		if exp.JuezAsignado == sujeto {
			lista = append(lista, exp)
		}
	}
	sort.Slice(lista, func(i, j int) bool { return lista[i].ID < lista[j].ID })
	return lista
}

// Recientes devuelve las últimas causas por fecha de creación (más nuevas
// primero), acotadas a `limite`.
func (e *expedientesMemoria) Recientes(limite int) []expedientes.Expediente {
	e.mu.Lock()
	defer e.mu.Unlock()
	lista := make([]expedientes.Expediente, 0, len(e.exp))
	for _, exp := range e.exp {
		lista = append(lista, exp)
	}
	sort.Slice(lista, func(i, j int) bool { return lista[i].CreadoEn.After(lista[j].CreadoEn) })
	if limite > 0 && len(lista) > limite {
		lista = lista[:limite]
	}
	return lista
}

// JuecesElegibles devuelve los jueces cuyo nivel de habilitación alcanza el nivel
// requerido por la causa (candidatos del sorteo), en orden estable.
func (e *expedientesMemoria) JuecesElegibles(nivel expedientes.NivelAutorizacion) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var elegibles []string
	for juez, hab := range e.jueces {
		if hab >= nivel {
			elegibles = append(elegibles, juez)
		}
	}
	sort.Strings(elegibles)
	return elegibles
}

// registrarJuez inscribe a un juez en el padrón de habilitaciones (para el sorteo
// y el control de acceso SEC-06).
func (e *expedientesMemoria) registrarJuez(sujeto string, nivel expedientes.NivelAutorizacion) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.jueces == nil {
		e.jueces = make(map[string]expedientes.NivelAutorizacion)
	}
	if e.niveles == nil {
		e.niveles = make(map[string]expedientes.NivelAutorizacion)
	}
	e.jueces[sujeto] = nivel
	e.niveles[sujeto] = nivel
}

// RegistrarJuez es la versión exportada para el provisioning desde el servidor.
func (e *expedientesMemoria) RegistrarJuez(sujeto string, nivel expedientes.NivelAutorizacion) {
	e.registrarJuez(sujeto, nivel)
}

// QuitarJuez retira al juez del padrón de habilitaciones (baja): deja de ser
// elegible para sorteos y pierde su nivel de acceso (SEC-06).
func (e *expedientesMemoria) QuitarJuez(sujeto string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.jueces, sujeto)
	delete(e.niveles, sujeto)
}

// Reasignar cambia el juez asignado de una causa (re-sorteo tras una baja).
func (e *expedientesMemoria) Reasignar(id string, nuevoJuez string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	exp, ok := e.exp[id]
	if !ok {
		return errors.New("gateway: expediente inexistente")
	}
	exp.JuezAsignado = nuevoJuez
	e.exp[id] = exp
	return nil
}

// mensajesMemoria implementa AlmacenMensajes para desarrollo y pruebas (sin
// cifrado: en producción se usa el adaptador PostgreSQL, que cifra en reposo).
type mensajesMemoria struct {
	mu    sync.Mutex
	hilos map[string][]MensajeCausa
}

func (m *mensajesMemoria) Guardar(msg MensajeCausa) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hilos == nil {
		m.hilos = make(map[string][]MensajeCausa)
	}
	m.hilos[msg.ExpedienteID] = append(m.hilos[msg.ExpedienteID], msg)
	return nil
}

func (m *mensajesMemoria) DeCausa(expedienteID string, limite int) ([]MensajeCausa, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	hilo := m.hilos[expedienteID]
	if len(hilo) > limite {
		hilo = hilo[len(hilo)-limite:]
	}
	salida := make([]MensajeCausa, len(hilo))
	copy(salida, hilo)
	return salida, nil
}

// MarcarResuelto cierra el ciclo de la causa (pendiente → resuelto) cuando el
// juez emite su sentencia.
func (e *expedientesMemoria) MarcarResuelto(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	exp, ok := e.exp[id]
	if !ok {
		return errors.New("gateway: expediente inexistente")
	}
	exp.Estado = expedientes.EstadoResuelto
	e.exp[id] = exp
	return nil
}
