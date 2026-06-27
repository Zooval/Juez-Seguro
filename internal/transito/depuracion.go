// Package transito implementa controles de la frontera de tránsito del gateway.
//
// SEC-26 — Depuración de metadatos de red. Criterio de aceptación:
//
//	Dado un paquete saliente desde el gateway hacia los microservicios, cuando
//	contenga metadatos sensibles de red (IP de origen, firmas del navegador),
//	entonces el sistema debe bloquearlos o anonimizarlos de inmediato.
//
// La depuración ocurre en el ingreso del gateway: se eliminan los encabezados que
// revelan la red de origen (cadena de proxies, IP) o huellas del cliente
// (User-Agent, client hints) y se anonimiza la dirección de origen, de modo que
// esos metadatos no puedan reenviarse al núcleo (NATS/microservicios) ni quedar
// en registros. Es lógica pura (regla §7.4), sin dependencias de red.
package transito

import (
	"net/http"
	"strings"
)

// DireccionAnonimizada reemplaza la dirección de origen (`RemoteAddr`) una vez
// depurada, para que ningún handler ni registro vea la IP real.
const DireccionAnonimizada = "anonimizado"

// encabezadosSensibles enumera (en minúsculas) los encabezados que revelan la red
// de origen o huellas del navegador. No se reenvían ni se procesan.
var encabezadosSensibles = map[string]struct{}{
	// Cadena de proxies / IP de origen.
	"x-forwarded-for":   {},
	"x-forwarded-host":  {},
	"x-forwarded-proto": {},
	"x-real-ip":         {},
	"x-client-ip":       {},
	"true-client-ip":    {},
	"cf-connecting-ip":  {},
	"forwarded":         {},
	"via":               {},
	// Huellas del navegador / cliente.
	"user-agent":         {},
	"referer":            {},
	"x-requested-with":   {},
	"dnt":                {},
	"accept-language":    {},
	"sec-ch-ua":          {},
	"sec-ch-ua-mobile":   {},
	"sec-ch-ua-platform": {},
	"sec-fetch-site":     {},
	"sec-fetch-mode":     {},
	"sec-fetch-dest":     {},
	"sec-fetch-user":     {},
}

// EsSensible indica si un encabezado revela metadatos de red o huella de cliente.
func EsSensible(nombre string) bool {
	_, ok := encabezadosSensibles[strings.ToLower(strings.TrimSpace(nombre))]
	return ok
}

// Depurar elimina de h todos los encabezados sensibles y devuelve los nombres
// (canónicos) que removió, para auditoría. Es idempotente: aplicarla de nuevo
// sobre un encabezado ya limpio no remueve nada.
func Depurar(h http.Header) []string {
	var removidos []string
	for nombre := range h {
		if EsSensible(nombre) {
			removidos = append(removidos, nombre)
		}
	}
	for _, nombre := range removidos {
		h.Del(nombre)
	}
	return removidos
}
