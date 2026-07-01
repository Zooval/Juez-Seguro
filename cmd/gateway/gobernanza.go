package main

import (
	"encoding/hex"
	"net/http"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/gobernanza"
)

type aprobacionJSON struct {
	ClavePublica string `json:"clave_publica"` // hex
	Firma        string `json:"firma"`         // hex
}

type peticionCambioCritico struct {
	Sesion       tokenSesion      `json:"sesion"`
	Operacion    string           `json:"operacion"`
	Nonce        string           `json:"nonce"`
	Motivo       string           `json:"motivo"`
	Aprobaciones []aprobacionJSON `json:"aprobaciones"`
}

// cambioCritico es el guardián multifirma de SEC-30: un administrador puede
// SOLICITAR desactivar el anonimato, el cifrado o la inmutabilidad de la
// auditoría, pero la operación queda BLOQUEADA salvo que la solicitud reúna el
// quórum m-de-n de aprobadores autorizados (cada uno firmándola con su clave
// Ed25519). Todo intento —autorizado o bloqueado— queda registrado en auditoría.
func (s *Servidor) cambioCritico(w http.ResponseWriter, r *http.Request) {
	if s.politicaGobernanza == nil {
		responderError(w, http.StatusServiceUnavailable, "gobernanza multifirma no configurada")
		return
	}
	var pet peticionCambioCritico
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	sujeto, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	// Solo un administrador puede iniciar la solicitud; aun así no le basta.
	if err := acceso.Autorizar(rol, acceso.FuncSolicitarCambioCritico); err != nil {
		responderError(w, http.StatusForbidden, "el rol no puede solicitar cambios críticos")
		return
	}

	sol := gobernanza.SolicitudCambioCritico{
		Operacion: gobernanza.OperacionCritica(pet.Operacion),
		Nonce:     pet.Nonce,
		Motivo:    pet.Motivo,
	}
	aprobaciones := make([]gobernanza.Aprobacion, 0, len(pet.Aprobaciones))
	for _, a := range pet.Aprobaciones {
		clave, err1 := hex.DecodeString(a.ClavePublica)
		firma, err2 := hex.DecodeString(a.Firma)
		if err1 != nil || err2 != nil {
			responderError(w, http.StatusBadRequest, "aprobación con hex inválido")
			return
		}
		aprobaciones = append(aprobaciones, gobernanza.Aprobacion{ClavePublica: clave, Firma: firma})
	}

	err := s.politicaGobernanza.Autorizar(sol, aprobaciones)
	s.auditarCambioCritico(sujeto, pet.Operacion, err == nil)
	if err != nil {
		// Bloqueado: sin quórum, con aprobadores no autorizados, firmas inválidas o
		// duplicadas. Se responde 403 con el motivo, sin filtrar secretos.
		responderJSON(w, http.StatusForbidden, map[string]string{
			"estado": "bloqueado",
			"motivo": err.Error(),
		})
		return
	}
	responderJSON(w, http.StatusOK, map[string]string{
		"estado":    "autorizado",
		"operacion": pet.Operacion,
	})
}

// auditarCambioCritico deja traza del intento de cambio crítico (autorizado o
// bloqueado) en el registro de auditoría, si está habilitado.
func (s *Servidor) auditarCambioCritico(sujeto, operacion string, autorizado bool) {
	if s.auditoria == nil {
		return
	}
	estado := "bloqueado"
	if autorizado {
		estado = "autorizado"
	}
	s.auditoria.Registrar(auditoria.Evento{
		Marca:            time.Now(),
		Tipo:             "cambio_critico_" + estado,
		Sujeto:           sujeto,
		EstadoValidacion: operacion,
	})
}
