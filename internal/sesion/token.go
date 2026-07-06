// Package sesion implementa la autenticación infalsificable de las credenciales
// de sesión (RF-04 / SEC-04, componente Common Criteria FIA_UAU.4).
//
// Un token de sesión se sella con HMAC-SHA256 bajo una clave secreta del
// servidor sobre (sujeto || nonce || expiración): cualquier alteración de
// cualquiera de esos campos invalida la firma y se rechaza (comparación en
// tiempo constante, §7.3). El token es REUTILIZABLE mientras no expire —el
// modelo de sesión de las superficies web—, y su ventana de validez está
// acotada por la marca de expiración, también firmada, de modo que una
// credencial copiada solo sirve durante ese lapso corto. La protección
// anti-replay del acto sensible (emisión de un fallo) es independiente: la
// aporta el nonce de un solo uso del propio sobre y su ventana de 10 minutos en
// el validador. Es lógica pura desacoplada del transporte (§7.4).
package sesion

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"
)

// TTLSesion es la vida de una credencial de sesión emitida. Pasado ese lapso el
// token expira y el usuario debe volver a autenticarse (SEC-03).
const TTLSesion = time.Hour

// Errores de autenticación de sesión.
var (
	// ErrTokenAlterado indica que la firma del token no coincide: fue alterado o
	// falsificado. El acceso debe rechazarse.
	ErrTokenAlterado = errors.New("sesion: token de sesión alterado o firma inválida")
	// ErrExpirada indica que la credencial superó su ventana de validez. Debe
	// re-autenticarse (SEC-03).
	ErrExpirada = errors.New("sesion: la credencial de sesión expiró; vuelva a autenticarse")
	// ErrReutilizacion se conserva para credenciales de acto de un solo uso.
	ErrReutilizacion = errors.New("sesion: reutilización de credencial detectada; sesión cerrada")
	// ErrTokenIncompleto indica que faltan campos obligatorios del token.
	ErrTokenIncompleto = errors.New("sesion: el token de sesión está incompleto")
)

// Nombres de los eventos de seguridad que se registran (RF-04). Son etiquetas
// de auditoría, no credenciales.
const (
	EventoTokenAlterado  = "sesion.token_alterado" // #nosec G101 -- nombre de evento de auditoría, no una credencial
	EventoSesionExpirada = "sesion.credencial_expirada"
)

// RegistroNonces detecta la reutilización de credenciales de acto (un solo uso).
// Se mantiene para futuras operaciones one-shot; la sesión web no lo consume.
type RegistroNonces interface {
	RegistrarSiEsNuevo(nonce string) bool
}

// SinkEventos recibe los eventos de seguridad para su auditoría.
type SinkEventos interface {
	RegistrarEvento(evento, sujeto string)
}

// TokenSesion es una credencial de sesión emitida por el sistema.
type TokenSesion struct {
	Sujeto string // identidad asociada a la sesión
	Nonce  string // UUIDv7: hace único el token
	Expira int64  // instante de expiración (Unix, segundos); firmado
	Firma  []byte // HMAC-SHA256 sobre (sujeto || 0x00 || nonce || 0x00 || expira)
}

// Autenticador emite y verifica tokens de sesión con una clave secreta del
// servidor.
type Autenticador struct {
	clave    []byte
	registro RegistroNonces // reservado para credenciales de acto; la sesión no lo consume
	eventos  SinkEventos
}

// NuevoAutenticador construye el autenticador. `claveSecreta` es la clave HMAC
// del servidor; `registro` queda disponible para credenciales de acto de un solo
// uso; `eventos` audita los incidentes.
func NuevoAutenticador(claveSecreta []byte, registro RegistroNonces, eventos SinkEventos) *Autenticador {
	return &Autenticador{clave: claveSecreta, registro: registro, eventos: eventos}
}

// Firmar emite la firma HMAC de un token para el sujeto, nonce y expiración
// dados (lo usa el emisor de la sesión).
func (a *Autenticador) Firmar(sujeto, nonce string, expira int64) []byte {
	return a.mac(sujeto, nonce, expira)
}

func (a *Autenticador) mac(sujeto, nonce string, expira int64) []byte {
	m := hmac.New(sha256.New, a.clave)
	m.Write([]byte(sujeto))
	m.Write([]byte{0x00}) // separador de dominio entre campos
	m.Write([]byte(nonce))
	m.Write([]byte{0x00})
	m.Write([]byte(strconv.FormatInt(expira, 10)))
	return m.Sum(nil)
}

// Verificar valida la autenticidad y vigencia de un token de sesión (RF-04):
//   - firma que no coincide (token alterado) -> registra el evento y devuelve
//     ErrTokenAlterado (rechazar acceso);
//   - token vencido -> registra el evento y devuelve ErrExpirada (re-autenticar).
//
// Solo devuelve nil cuando el token es auténtico y está vigente. El token es
// reutilizable dentro de su ventana de validez.
func (a *Autenticador) Verificar(t TokenSesion) error {
	if t.Sujeto == "" || t.Nonce == "" || len(t.Firma) == 0 || t.Expira == 0 {
		return ErrTokenIncompleto
	}

	esperado := a.mac(t.Sujeto, t.Nonce, t.Expira)
	if !hmac.Equal(esperado, t.Firma) {
		a.eventos.RegistrarEvento(EventoTokenAlterado, t.Sujeto)
		return ErrTokenAlterado
	}

	if time.Now().Unix() > t.Expira {
		a.eventos.RegistrarEvento(EventoSesionExpirada, t.Sujeto)
		return ErrExpirada
	}

	return nil
}
