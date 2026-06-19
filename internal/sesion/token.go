// Package sesion implementa la autenticación infalsificable de las credenciales
// de sesión (RF-04 / SEC-04, componente Common Criteria FIA_UAU.3).
//
// Un token de sesión se sella con HMAC-SHA256 bajo una clave secreta del
// servidor: cualquier alteración del token invalida la firma y se rechaza
// (comparación en tiempo constante, §7.3). Cada token incluye un nonce de un
// solo uso (UUIDv7); si se reutiliza una credencial copiada, se detecta la
// inconsistencia, se cierra la sesión y se registra el evento. Es lógica pura
// desacoplada del transporte (§7.4); el gateway provee el registro de nonces y
// el sink de eventos.
package sesion

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// Errores de autenticación de sesión.
var (
	// ErrTokenAlterado indica que la firma del token no coincide: fue alterado o
	// falsificado. El acceso debe rechazarse.
	ErrTokenAlterado = errors.New("sesion: token de sesión alterado o firma inválida")
	// ErrReutilizacion indica que la credencial ya fue usada (copia/replay). La
	// sesión debe cerrarse de inmediato.
	ErrReutilizacion = errors.New("sesion: reutilización de credencial detectada; sesión cerrada")
	// ErrTokenIncompleto indica que faltan campos obligatorios del token.
	ErrTokenIncompleto = errors.New("sesion: el token de sesión está incompleto")
)

// Nombres de los eventos de seguridad que se registran (RF-04). Son etiquetas
// de auditoría, no credenciales.
const (
	EventoTokenAlterado = "sesion.token_alterado" // #nosec G101 -- nombre de evento de auditoría, no una credencial
	EventoReutilizacion = "sesion.reutilizacion_credencial"
)

// RegistroNonces detecta la reutilización de credenciales. La implementación
// concreta (KV de NATS con TTL, sección 5 del contexto) la provee el gateway y
// debe ser atómica: RegistrarSiEsNuevo devuelve true solo la primera vez que ve
// el nonce, y false en cualquier reintento posterior.
type RegistroNonces interface {
	RegistrarSiEsNuevo(nonce string) bool
}

// SinkEventos recibe los eventos de seguridad para su auditoría. La
// implementación concreta la provee el subsistema de auditoría.
type SinkEventos interface {
	RegistrarEvento(evento, sujeto string)
}

// TokenSesion es una credencial de sesión emitida por el sistema.
type TokenSesion struct {
	Sujeto string // identidad asociada a la sesión
	Nonce  string // UUIDv7 de un solo uso
	Firma  []byte // HMAC-SHA256 sobre (sujeto || 0x00 || nonce)
}

// Autenticador emite y verifica tokens de sesión con una clave secreta del
// servidor.
type Autenticador struct {
	clave    []byte
	registro RegistroNonces
	eventos  SinkEventos
}

// NuevoAutenticador construye el autenticador. `claveSecreta` es la clave HMAC
// del servidor; `registro` detecta reutilización; `eventos` audita los
// incidentes.
func NuevoAutenticador(claveSecreta []byte, registro RegistroNonces, eventos SinkEventos) *Autenticador {
	return &Autenticador{clave: claveSecreta, registro: registro, eventos: eventos}
}

// Firmar emite la firma HMAC de un token para el sujeto y nonce dados (lo usa el
// emisor de la sesión).
func (a *Autenticador) Firmar(sujeto, nonce string) []byte {
	return a.mac(sujeto, nonce)
}

func (a *Autenticador) mac(sujeto, nonce string) []byte {
	m := hmac.New(sha256.New, a.clave)
	m.Write([]byte(sujeto))
	m.Write([]byte{0x00}) // separador de dominio entre campos
	m.Write([]byte(nonce))
	return m.Sum(nil)
}

// Verificar valida la autenticidad y unicidad de un token de sesión (RF-04):
//   - firma que no coincide (token alterado) -> registra el evento y devuelve
//     ErrTokenAlterado (rechazar acceso);
//   - nonce ya utilizado (credencial copiada) -> registra el evento y devuelve
//     ErrReutilizacion (la sesión debe cerrarse).
//
// Solo devuelve nil cuando el token es auténtico y se usa por primera vez.
func (a *Autenticador) Verificar(t TokenSesion) error {
	if t.Sujeto == "" || t.Nonce == "" || len(t.Firma) == 0 {
		return ErrTokenIncompleto
	}

	esperado := a.mac(t.Sujeto, t.Nonce)
	if !hmac.Equal(esperado, t.Firma) {
		a.eventos.RegistrarEvento(EventoTokenAlterado, t.Sujeto)
		return ErrTokenAlterado
	}

	if !a.registro.RegistrarSiEsNuevo(t.Nonce) {
		a.eventos.RegistrarEvento(EventoReutilizacion, t.Sujeto)
		return ErrReutilizacion
	}

	return nil
}
