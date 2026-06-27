// Package auditoria implementa el registro de eventos de seguridad consultable.
//
// SEC-20 — Consulta de logs restringida por rol. Criterio de aceptación:
//
//	Dado un usuario sin rol auditor, cuando intente consultar logs, entonces el
//	sistema debe denegar el acceso. Dado un auditor autorizado, cuando consulte
//	registros, entonces podrá filtrarlos por fecha, tipo de evento y estado de
//	validación.
//
// El control de acceso (solo el rol auditor consulta) lo aplica el gateway; este
// paquete provee el almacén consultable y la lógica de filtrado, pura y aislada
// (regla §7.4). En producción el `RegistroMemoria` se sustituye por la base de
// datos de auditoría físicamente aislada.
package auditoria

import (
	"sort"
	"sync"
	"time"
)

// Evento es una entrada del registro de auditoría.
type Evento struct {
	Marca            time.Time `json:"marca"`
	Tipo             string    `json:"tipo"`
	Sujeto           string    `json:"sujeto"`
	EstadoValidacion string    `json:"estado_validacion,omitempty"`
}

// Filtro restringe una consulta. Los campos en su valor cero no filtran, de modo
// que un filtro vacío devuelve todo. Cubre los tres ejes de SEC-20: fecha
// (rango `Desde`/`Hasta`), tipo de evento y estado de validación.
type Filtro struct {
	Desde            time.Time
	Hasta            time.Time
	Tipo             string
	EstadoValidacion string
}

// Coincide indica si `e` satisface `f`. Lógica pura y verificable.
func Coincide(e Evento, f Filtro) bool {
	if !f.Desde.IsZero() && e.Marca.Before(f.Desde) {
		return false
	}
	if !f.Hasta.IsZero() && e.Marca.After(f.Hasta) {
		return false
	}
	if f.Tipo != "" && e.Tipo != f.Tipo {
		return false
	}
	if f.EstadoValidacion != "" && e.EstadoValidacion != f.EstadoValidacion {
		return false
	}
	return true
}

// Registro es el puerto de auditoría: registra eventos y los consulta con filtro.
type Registro interface {
	Registrar(e Evento)
	Consultar(f Filtro) []Evento
}

// RegistroMemoria es un registro en memoria, seguro para uso concurrente (los
// sinks de varios componentes escriben en él mientras el gateway lo consulta).
type RegistroMemoria struct {
	mu      sync.Mutex
	eventos []Evento
}

// NuevoRegistroMemoria crea un registro vacío.
func NuevoRegistroMemoria() *RegistroMemoria {
	return &RegistroMemoria{}
}

// Registrar añade un evento al registro.
func (r *RegistroMemoria) Registrar(e Evento) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.eventos = append(r.eventos, e)
}

// Consultar devuelve los eventos que cumplen el filtro, del más reciente al más
// antiguo. Nunca devuelve nil (lista vacía si no hay coincidencias).
func (r *RegistroMemoria) Consultar(f Filtro) []Evento {
	r.mu.Lock()
	defer r.mu.Unlock()
	resultado := make([]Evento, 0)
	for _, e := range r.eventos {
		if Coincide(e, f) {
			resultado = append(resultado, e)
		}
	}
	sort.Slice(resultado, func(i, j int) bool {
		return resultado[i].Marca.After(resultado[j].Marca)
	})
	return resultado
}
