// Package gobernanza implementa el control multifirma de las operaciones
// críticas del sistema (SEC-30 / RF-30, FMT_MOF.1). Ninguna persona —ni siquiera
// un administrador técnico— puede por sí sola desactivar el anonimato, el cifrado
// o la inmutabilidad de la auditoría: la operación queda BLOQUEADA salvo que se
// reúna un quórum m-de-n de aprobadores autorizados, cada uno firmando la misma
// solicitud con su clave Ed25519.
//
// La verificación usa `crypto/ed25519` de la biblioteca estándar (regla §7.2: sin
// criptografía casera). El paquete es lógica pura, sin dependencias de red
// (regla §7.4): el gateway lo cablea como guardián de sus endpoints críticos.
package gobernanza

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Errores de gobernanza.
var (
	ErrOperacionDesconocida  = errors.New("gobernanza: operación crítica desconocida")
	ErrSolicitudInvalida     = errors.New("gobernanza: la solicitud de cambio crítico es inválida")
	ErrPoliticaInvalida      = errors.New("gobernanza: política multifirma inválida")
	ErrAprobadorNoAutorizado = errors.New("gobernanza: aprobador no autorizado por la política")
	ErrAprobacionDuplicada   = errors.New("gobernanza: aprobación duplicada del mismo aprobador")
	ErrFirmaInvalida         = errors.New("gobernanza: firma de aprobación inválida")
	ErrUmbralNoAlcanzado     = errors.New("gobernanza: no se alcanzó el umbral de aprobaciones")
)

// OperacionCritica es una acción que degrada las garantías de seguridad del
// sistema y que, por tanto, exige aprobación multifirma (SEC-30).
type OperacionCritica string

const (
	DesactivarAnonimato     OperacionCritica = "desactivar_anonimato"
	DesactivarCifrado       OperacionCritica = "desactivar_cifrado"
	DesactivarInmutabilidad OperacionCritica = "desactivar_inmutabilidad_auditoria"
)

func operacionValida(op OperacionCritica) bool {
	switch op {
	case DesactivarAnonimato, DesactivarCifrado, DesactivarInmutabilidad:
		return true
	default:
		return false
	}
}

// SolicitudCambioCritico describe la operación crítica que se pretende ejecutar.
// El Nonce (UUIDv7) la hace única e irrepetible: las aprobaciones firman una
// solicitud concreta y no pueden reutilizarse para otra.
type SolicitudCambioCritico struct {
	Operacion OperacionCritica
	Nonce     string
	Motivo    string
}

// BytesCanonicos produce la representación determinista que los aprobadores
// firman. Lleva un prefijo de dominio (evita que una firma se reutilice en otro
// protocolo) y campos con prefijo de longitud (evita ambigüedades de
// concatenación).
func (s SolicitudCambioCritico) BytesCanonicos() []byte {
	var b bytes.Buffer
	b.WriteString("juezseguro/gobernanza/cambio-critico/v1\n")
	escribirCampo(&b, []byte(s.Operacion))
	escribirCampo(&b, []byte(s.Nonce))
	escribirCampo(&b, []byte(s.Motivo))
	return b.Bytes()
}

func escribirCampo(b *bytes.Buffer, campo []byte) {
	// Los campos canónicos son pequeños (enum, UUID, motivo breve). Se acota la
	// longitud a uint32 con un chequeo explícito para descartar el desborde entero
	// que marca gosec G115; una longitud mayor a 4 GiB es imposible con las
	// entradas del sistema. Productor y verificador usan esta misma función, así
	// que la codificación firmada sigue siendo determinista.
	n := len(campo)
	if n > math.MaxUint32 {
		n = math.MaxUint32
	}
	var longitud [4]byte
	binary.BigEndian.PutUint32(longitud[:], uint32(n))
	b.Write(longitud[:])
	b.Write(campo)
}

// Aprobacion es la firma Ed25519 de un aprobador sobre BytesCanonicos.
type Aprobacion struct {
	ClavePublica []byte
	Firma        []byte
}

// Politica define quiénes pueden aprobar (claves públicas autorizadas) y cuántas
// aprobaciones distintas hacen falta (umbral m-de-n).
type Politica struct {
	aprobadores map[string]struct{} // hex de las claves públicas autorizadas
	umbral      int
}

// NuevaPolitica valida y construye la política: el umbral debe estar entre 1 y el
// número de aprobadores autorizados, y cada clave debe ser un Ed25519 válido de
// 32 bytes. Las claves duplicadas se colapsan.
func NuevaPolitica(aprobadores [][]byte, umbral int) (Politica, error) {
	if umbral < 1 {
		return Politica{}, fmt.Errorf("%w: el umbral debe ser >= 1", ErrPoliticaInvalida)
	}
	set := make(map[string]struct{}, len(aprobadores))
	for _, a := range aprobadores {
		if len(a) != ed25519.PublicKeySize {
			return Politica{}, fmt.Errorf("%w: clave de aprobador de tamaño inválido", ErrPoliticaInvalida)
		}
		set[hex.EncodeToString(a)] = struct{}{}
	}
	if umbral > len(set) {
		return Politica{}, fmt.Errorf("%w: umbral %d mayor que %d aprobadores", ErrPoliticaInvalida, umbral, len(set))
	}
	return Politica{aprobadores: set, umbral: umbral}, nil
}

// Umbral es el número de aprobaciones distintas requeridas.
func (p Politica) Umbral() int { return p.umbral }

// Configurada indica si la política tiene aprobadores y umbral válidos.
func (p Politica) Configurada() bool { return p.umbral > 0 && len(p.aprobadores) > 0 }

// Autorizar devuelve nil solo si la solicitud reúne al menos `umbral` aprobaciones
// DISTINTAS de aprobadores AUTORIZADOS, cada una con firma Ed25519 válida sobre la
// misma solicitud. Ante la primera aprobación no autorizada, duplicada o con firma
// inválida, bloquea la operación (SEC-30). No revela ningún secreto.
func (p Politica) Autorizar(sol SolicitudCambioCritico, aprobaciones []Aprobacion) error {
	if !operacionValida(sol.Operacion) {
		return ErrOperacionDesconocida
	}
	if strings.TrimSpace(sol.Nonce) == "" {
		return fmt.Errorf("%w: falta el nonce", ErrSolicitudInvalida)
	}
	if !p.Configurada() {
		return ErrPoliticaInvalida
	}

	mensaje := sol.BytesCanonicos()
	vistos := make(map[string]struct{}, len(aprobaciones))
	validas := 0
	for _, ap := range aprobaciones {
		if len(ap.ClavePublica) != ed25519.PublicKeySize {
			return ErrFirmaInvalida
		}
		clave := hex.EncodeToString(ap.ClavePublica)
		if _, autorizado := p.aprobadores[clave]; !autorizado {
			return ErrAprobadorNoAutorizado
		}
		if _, repetido := vistos[clave]; repetido {
			return ErrAprobacionDuplicada
		}
		if !ed25519.Verify(ed25519.PublicKey(ap.ClavePublica), mensaje, ap.Firma) {
			return ErrFirmaInvalida
		}
		vistos[clave] = struct{}{}
		validas++
	}
	if validas < p.umbral {
		return fmt.Errorf("%w: %d de %d requeridas", ErrUmbralNoAlcanzado, validas, p.umbral)
	}
	return nil
}
