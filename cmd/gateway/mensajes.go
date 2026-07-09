package main

import (
	"net/http"
	"strings"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
)

// Mensajería del despacho: canal de comunicación POR CAUSA entre la secretaría
// y el juez ponente, diseñado para no romper la reserva de identidad del juez:
//
//   - La secretaría escribe "al despacho de la causa", nunca a una persona: no
//     conoce ni ve quién es el juez asignado.
//   - Los remitentes se muestran solo por su función ("Secretaría"/"Despacho");
//     la identidad real no viaja en el hilo. Queda únicamente en la traza de
//     auditoría (los auditores son la parte confiable).
//   - Los mensajes se guardan CIFRADOS en reposo (AES-256-GCM con la clave
//     GATEWAY_CLAVE_MENSAJES); en tránsito los cubre el TLS del borde.
//   - No hay conexiones persistentes (WebSocket): la consola consulta el hilo
//     periódicamente. Menos superficie, mismo resultado para este uso.

// remitentes visibles en el hilo (funciones, nunca identidades).
const (
	remitenteSecretaria = "Secretaría"
	remitenteDespacho   = "Despacho"
)

// longitudMaxMensaje acota el cuerpo (contra abuso y almacenamiento excesivo).
const longitudMaxMensaje = 2000

// MensajeCausa es un mensaje del hilo de una causa.
type MensajeCausa struct {
	ExpedienteID string
	Remitente    string // función visible, no identidad
	Texto        string
	EnviadoEn    time.Time
}

// AlmacenMensajes persiste los hilos por causa. La implementación PostgreSQL
// cifra el texto en reposo; la de memoria es solo para desarrollo y pruebas.
type AlmacenMensajes interface {
	Guardar(m MensajeCausa) error
	DeCausa(expedienteID string, limite int) ([]MensajeCausa, error)
}

type peticionEnviarMensaje struct {
	Sesion       tokenSesion `json:"sesion"`
	ExpedienteID string      `json:"expediente_id"`
	Texto        string      `json:"texto"`
}

type peticionHilo struct {
	Sesion       tokenSesion `json:"sesion"`
	ExpedienteID string      `json:"expediente_id"`
}

type mensajeVista struct {
	Remitente string `json:"remitente"`
	Texto     string `json:"texto"`
	EnviadoEn string `json:"enviado_en"`
}

// autorizarMensajeria decide si el sujeto puede participar en el hilo de la
// causa y con qué función visible. Reglas: el juez, solo en causas que le
// están asignadas; la secretaría, en cualquier causa existente (es quien las
// gestiona); nadie más. Denegación por defecto.
func (s *Servidor) autorizarMensajeria(w http.ResponseWriter, sujeto string, rol acceso.Rol, expedienteID string) (string, bool) {
	if strings.TrimSpace(expedienteID) == "" {
		responderError(w, http.StatusBadRequest, "se requiere la causa del hilo")
		return "", false
	}
	exp, existe := s.expedientes.Expediente(expedienteID)
	if !existe {
		responderError(w, http.StatusNotFound, "la causa no existe")
		return "", false
	}
	switch rol {
	case acceso.RolJuez:
		if exp.JuezAsignado != sujeto {
			responderError(w, http.StatusForbidden, "la causa no está asignada al solicitante")
			return "", false
		}
		return remitenteDespacho, true
	case acceso.RolSecretario:
		if err := acceso.Autorizar(rol, acceso.FuncGestionarExpedientes); err != nil {
			responderError(w, http.StatusForbidden, "el rol no participa en la mensajería")
			return "", false
		}
		return remitenteSecretaria, true
	default:
		responderError(w, http.StatusForbidden, "el rol no participa en la mensajería")
		return "", false
	}
}

// enviarMensaje publica un mensaje en el hilo de la causa.
func (s *Servidor) enviarMensaje(w http.ResponseWriter, r *http.Request) {
	if s.mensajes == nil || s.expedientes == nil {
		responderError(w, http.StatusServiceUnavailable, "mensajería no disponible")
		return
	}
	var pet peticionEnviarMensaje
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	sujeto, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	remitente, ok := s.autorizarMensajeria(w, sujeto, rol, pet.ExpedienteID)
	if !ok {
		return
	}
	texto := strings.TrimSpace(pet.Texto)
	if texto == "" {
		responderError(w, http.StatusBadRequest, "el mensaje está vacío")
		return
	}
	if len([]rune(texto)) > longitudMaxMensaje {
		responderError(w, http.StatusBadRequest, "el mensaje excede la longitud permitida")
		return
	}

	m := MensajeCausa{
		ExpedienteID: pet.ExpedienteID,
		Remitente:    remitente,
		Texto:        texto,
		EnviadoEn:    time.Now(),
	}
	if err := s.mensajes.Guardar(m); err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo guardar el mensaje")
		return
	}
	// Traza para el auditor: quién escribió en qué causa (la identidad real
	// NO viaja en el hilo; solo queda aquí).
	if s.auditoria != nil {
		s.auditoria.Registrar(auditoria.Evento{
			Marca:            time.Now(),
			Tipo:             "mensaje_causa",
			Sujeto:           sujeto,
			EstadoValidacion: pet.ExpedienteID,
		})
	}
	responderJSON(w, http.StatusCreated, map[string]string{"estado": "enviado"})
}

// hiloMensajes devuelve los mensajes de la causa, del más antiguo al más
// reciente, con el remitente por función (sin identidades).
func (s *Servidor) hiloMensajes(w http.ResponseWriter, r *http.Request) {
	if s.mensajes == nil || s.expedientes == nil {
		responderError(w, http.StatusServiceUnavailable, "mensajería no disponible")
		return
	}
	var pet peticionHilo
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	sujeto, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if _, ok := s.autorizarMensajeria(w, sujeto, rol, pet.ExpedienteID); !ok {
		return
	}

	lista, err := s.mensajes.DeCausa(pet.ExpedienteID, 100)
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo leer el hilo")
		return
	}
	vista := make([]mensajeVista, 0, len(lista))
	for _, m := range lista {
		vista = append(vista, mensajeVista{
			Remitente: m.Remitente,
			Texto:     m.Texto,
			EnviadoEn: m.EnviadoEn.Format(time.RFC3339),
		})
	}
	responderJSON(w, http.StatusOK, vista)
}
