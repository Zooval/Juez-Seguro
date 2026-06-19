// Package acceso implementa controles de acceso de la frontera. Aquí: el manejo
// de fallos de autenticación con bloqueo temporal (RF-05 / SEC-05, componente
// Common Criteria FIA_AFL.1). Es lógica pura y segura para uso concurrente,
// desacoplada del transporte (§7.4); el gateway la invoca por cada intento.
package acceso

import (
	"sync"
	"time"
)

const (
	// MaxIntentosFallidos es el número de fallos consecutivos que dispara el
	// bloqueo temporal.
	MaxIntentosFallidos = 5
	// DuracionBloqueo es el tiempo que una cuenta permanece bloqueada.
	DuracionBloqueo = 15 * time.Minute
)

// MensajeGenerico es la respuesta uniforme que se muestra mientras una cuenta
// está bloqueada; no revela información sensible (RF-05, criterio 2).
const MensajeGenerico = "no fue posible autenticar; intente más tarde"

// EventoCuentaBloqueada es la alerta de seguridad emitida ante un bloqueo por
// fuerza bruta (RF-05, criterio 3).
const EventoCuentaBloqueada = "acceso.cuenta_bloqueada"

// Reloj abstrae la fuente de tiempo para poder probar el bloqueo temporal.
type Reloj func() time.Time

// SinkAlertas recibe las alertas de seguridad; las consume el monitoreo o la
// auditoría.
type SinkAlertas interface {
	Alertar(evento, sujeto string)
}

// ControlIntentos contabiliza los fallos de autenticación por sujeto y aplica un
// bloqueo temporal tras MaxIntentosFallidos fallos consecutivos.
type ControlIntentos struct {
	mu      sync.Mutex
	estados map[string]*estado
	reloj   Reloj
	alertas SinkAlertas
}

type estado struct {
	fallos         int
	bloqueadoHasta time.Time
}

// NuevoControlIntentos construye el control con la fuente de tiempo y el sink de
// alertas dados.
func NuevoControlIntentos(reloj Reloj, alertas SinkAlertas) *ControlIntentos {
	return &ControlIntentos{
		estados: make(map[string]*estado),
		reloj:   reloj,
		alertas: alertas,
	}
}

// EstaBloqueado indica si el sujeto tiene un bloqueo vigente.
func (c *ControlIntentos) EstaBloqueado(sujeto string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.estados[sujeto]
	return e != nil && c.reloj().Before(e.bloqueadoHasta)
}

// RegistrarFallo contabiliza un intento fallido. Al alcanzar el máximo de fallos
// consecutivos, bloquea temporalmente la cuenta y emite una alerta de seguridad.
// Devuelve true si la cuenta queda bloqueada tras este intento.
func (c *ControlIntentos) RegistrarFallo(sujeto string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.estados[sujeto]
	if e == nil {
		e = &estado{}
		c.estados[sujeto] = e
	}
	if c.reloj().Before(e.bloqueadoHasta) {
		return true // ya bloqueado; no se sigue contando
	}

	e.fallos++
	if e.fallos >= MaxIntentosFallidos {
		e.bloqueadoHasta = c.reloj().Add(DuracionBloqueo)
		e.fallos = 0
		c.alertas.Alertar(EventoCuentaBloqueada, sujeto)
		return true
	}
	return false
}

// RegistrarExito reinicia el contador del sujeto tras una autenticación exitosa:
// los cinco fallos que disparan el bloqueo deben ser consecutivos.
func (c *ControlIntentos) RegistrarExito(sujeto string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.estados, sujeto)
}
