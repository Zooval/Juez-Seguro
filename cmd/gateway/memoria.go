package main

import (
	"log"
	"sync"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
)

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
	registro *auditoria.RegistroMemoria
}

func (s sinkAuditoria) RegistrarEvento(evento, sujeto string) {
	log.Printf("[evento] %s sujeto=%s", evento, sujeto)
	s.registro.Registrar(auditoria.Evento{Marca: time.Now(), Tipo: evento, Sujeto: sujeto})
}

func (s sinkAuditoria) Alertar(evento, sujeto string) {
	log.Printf("[ALERTA] %s sujeto=%s", evento, sujeto)
	s.registro.Registrar(auditoria.Evento{Marca: time.Now(), Tipo: evento, Sujeto: sujeto})
}
