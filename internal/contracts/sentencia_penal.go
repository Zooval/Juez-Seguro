package contracts

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// SentenciaPenal es el contenido estructurado de una resolución penal que el juez
// compone en el cliente y que viaja (serializado) como `documento_cifrado` del
// SobreFallo. El backend nunca la descifra; este tipo permite que el cliente la
// construya/valide y que el portal de consulta la muestre de forma uniforme.
//
// Anonimato por diseño (SEC-13/16): la sentencia NO contiene la identidad del
// juez. El encabezado se atribuye al "Tribunal"; la identidad real solo viaja
// cifrada hacia la clave de umbral de auditoría (campo `cifrado_identidad`) y
// solo k auditores pueden revelarla (SEC-15).

// Veredicto es el sentido del fallo penal.
type Veredicto string

const (
	VeredictoCulpable Veredicto = "culpable"
	VeredictoAbsuelto Veredicto = "absuelto"
)

// TipoPena clasifica la sanción impuesta en una condena.
type TipoPena string

const (
	PenaPrivativaLibertad TipoPena = "privativa_libertad"
	PenaMulta             TipoPena = "multa"
	PenaMixta             TipoPena = "mixta"
)

// Errores de validación de la sentencia penal.
var (
	ErrSentenciaSinExpediente    = errors.New("contracts: la sentencia debe referir un número de expediente")
	ErrSentenciaSinConsiderandos = errors.New("contracts: la sentencia debe incluir considerandos")
	ErrVeredictoInvalido         = errors.New("contracts: el veredicto debe ser culpable o absuelto")
	ErrCondenaSinPena            = errors.New("contracts: una condena (culpable) debe especificar la pena")
	ErrAbsolucionConPena         = errors.New("contracts: una absolución no puede llevar pena")
	ErrAbsolucionSinMotivo       = errors.New("contracts: una absolución debe indicar el motivo")
	ErrTipoPenaInvalido          = errors.New("contracts: tipo de pena inválido")
	ErrPenaPrivativaSinDuracion  = errors.New("contracts: la pena privativa de libertad requiere duración en meses")
	ErrPenaMultaSinMonto         = errors.New("contracts: la pena de multa requiere un monto")
)

// Pena describe la sanción de una condena. Según el tipo se exige duración
// (privativa/mixta) y/o monto (multa/mixta).
type Pena struct {
	Tipo          TipoPena `json:"tipo"`
	DuracionMeses int      `json:"duracion_meses,omitempty"`
	MultaCentavos int64    `json:"multa_centavos,omitempty"`
	Detalle       string   `json:"detalle,omitempty"`
}

// SentenciaPenal es la resolución estructurada (parte expositiva, considerativa y
// resolutiva) sin identidad del juez.
type SentenciaPenal struct {
	NumeroExpediente string    `json:"numero_expediente"`
	Fecha            time.Time `json:"fecha"`
	Veredicto        Veredicto `json:"veredicto"`
	Considerandos    string    `json:"considerandos"`
	NormasAplicadas  []string  `json:"normas_aplicadas,omitempty"`
	Pena             *Pena     `json:"pena,omitempty"`              // requerida si culpable
	MotivoAbsolucion string    `json:"motivo_absolucion,omitempty"` // requerido si absuelto
}

// Validar comprueba la coherencia de la resolución (parte resolutiva acorde al
// veredicto). Deniega construcciones contradictorias (condena sin pena,
// absolución con pena, etc.).
func (s SentenciaPenal) Validar() error {
	if strings.TrimSpace(s.NumeroExpediente) == "" {
		return ErrSentenciaSinExpediente
	}
	if strings.TrimSpace(s.Considerandos) == "" {
		return ErrSentenciaSinConsiderandos
	}
	switch s.Veredicto {
	case VeredictoCulpable:
		if s.Pena == nil {
			return ErrCondenaSinPena
		}
		if err := s.Pena.validar(); err != nil {
			return err
		}
	case VeredictoAbsuelto:
		if s.Pena != nil {
			return ErrAbsolucionConPena
		}
		if strings.TrimSpace(s.MotivoAbsolucion) == "" {
			return ErrAbsolucionSinMotivo
		}
	default:
		return ErrVeredictoInvalido
	}
	return nil
}

func (p Pena) validar() error {
	switch p.Tipo {
	case PenaPrivativaLibertad:
		if p.DuracionMeses <= 0 {
			return ErrPenaPrivativaSinDuracion
		}
	case PenaMulta:
		if p.MultaCentavos <= 0 {
			return ErrPenaMultaSinMonto
		}
	case PenaMixta:
		if p.DuracionMeses <= 0 {
			return ErrPenaPrivativaSinDuracion
		}
		if p.MultaCentavos <= 0 {
			return ErrPenaMultaSinMonto
		}
	default:
		return ErrTipoPenaInvalido
	}
	return nil
}

// Serializar codifica la sentencia para incrustarla como documento del fallo.
func (s SentenciaPenal) Serializar() ([]byte, error) {
	return json.Marshal(s)
}

// DeserializarSentenciaPenal decodifica una sentencia desde el documento del
// fallo, devolviendo un error explícito si el JSON es inválido.
func DeserializarSentenciaPenal(datos []byte) (SentenciaPenal, error) {
	var s SentenciaPenal
	if err := json.Unmarshal(datos, &s); err != nil {
		return SentenciaPenal{}, err
	}
	return s, nil
}
