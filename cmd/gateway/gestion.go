package main

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/persistencia"
	"juezseguro/core/internal/sesion"
)

// verificarSesionYRol valida la credencial de sesión (SEC-04) y resuelve el rol
// del sujeto (SEC-01). Escribe la respuesta de error y devuelve ok=false si la
// sesión es inválida o el sujeto no tiene rol.
func (s *Servidor) verificarSesionYRol(w http.ResponseWriter, tok tokenSesion) (string, acceso.Rol, bool) {
	firma, err := hex.DecodeString(tok.Firma)
	if err != nil {
		responderError(w, http.StatusBadRequest, "firma de sesión inválida")
		return "", "", false
	}
	if err := s.autenticador.Verificar(sesion.TokenSesion{Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: firma}); err != nil {
		responderError(w, http.StatusUnauthorized, "credencial de sesión inválida")
		return "", "", false
	}
	rol, ok := s.almacenRoles.RolDe(tok.Sujeto)
	if !ok {
		responderError(w, http.StatusForbidden, "sin rol asignado")
		return "", "", false
	}
	return tok.Sujeto, rol, true
}

type peticionPerfil struct {
	Sesion tokenSesion `json:"sesion"`
}

// miPerfil devuelve el sujeto y el rol de la sesión (para que la superficie web
// muestre la consola del rol). No revela nada que la sesión no sepa ya de sí
// misma; una sesión inválida o sin rol se deniega igual que en el resto.
func (s *Servidor) miPerfil(w http.ResponseWriter, r *http.Request) {
	var pet peticionPerfil
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	sujeto, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	responderJSON(w, http.StatusOK, map[string]string{
		"sujeto": sujeto,
		"rol":    string(rol),
	})
}

type peticionCrearExpediente struct {
	Sesion    tokenSesion `json:"sesion"`
	Numero    string      `json:"numero"`
	Tipo      string      `json:"tipo"`
	Delito    string      `json:"delito"` // tipo penal imputado (artículo COIP)
	Fiscalia  string      `json:"fiscalia"`
	Procesado string      `json:"procesado"`
	Defensor  string      `json:"defensor"`
	Victima   string      `json:"victima"`
	Acusacion string      `json:"acusacion"` // dictamen acusatorio de la Fiscalía
	Hechos    string      `json:"hechos"`
	Pruebas   []string    `json:"pruebas"` // elementos de convicción
	Nivel     int         `json:"nivel"`
}

// crearExpediente implementa el alta de una causa por el Secretario y su
// asignación a un juez POR SORTEO (separación de funciones: el secretario no
// juzga). Deniega 403 a cualquier rol sin `gestionar_expedientes`.
func (s *Servidor) crearExpediente(w http.ResponseWriter, r *http.Request) {
	if s.gestionExp == nil {
		responderError(w, http.StatusServiceUnavailable, "gestión de expedientes no disponible")
		return
	}
	var pet peticionCrearExpediente
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	_, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if err := acceso.Autorizar(rol, acceso.FuncGestionarExpedientes); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para gestionar expedientes")
		return
	}
	if strings.TrimSpace(pet.Numero) == "" || strings.TrimSpace(pet.Procesado) == "" {
		responderError(w, http.StatusBadRequest, "el expediente requiere número y procesado")
		return
	}
	nivel, err := nivelDesde(pet.Nivel)
	if err != nil {
		responderError(w, http.StatusBadRequest, "nivel de reserva inválido")
		return
	}

	// Sorteo de asignación entre los jueces habilitados para el nivel.
	candidatos := s.gestionExp.JuecesElegibles(nivel)
	juez, err := expedientes.Sortear(candidatos, s.fuenteSorteo)
	if err != nil {
		if errors.Is(err, expedientes.ErrSinJuecesElegibles) {
			responderError(w, http.StatusConflict, "no hay jueces habilitados para el nivel de la causa")
			return
		}
		responderError(w, http.StatusInternalServerError, "no se pudo sortear el juez")
		return
	}

	id, err := persistencia.GenerarUUIDv7()
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo generar el identificador")
		return
	}
	tipo := pet.Tipo
	if strings.TrimSpace(tipo) == "" {
		tipo = "penal"
	}
	// Pruebas: se descartan las entradas vacías (la UI envía una por línea).
	pruebas := make([]string, 0, len(pet.Pruebas))
	for _, p := range pet.Pruebas {
		if v := strings.TrimSpace(p); v != "" {
			pruebas = append(pruebas, v)
		}
	}
	exp := expedientes.Expediente{
		ID:     "EXP-" + id,
		Numero: pet.Numero,
		Tipo:   tipo,
		Delito: pet.Delito,
		Partes: expedientes.Partes{
			Fiscalia:  pet.Fiscalia,
			Procesado: pet.Procesado,
			Defensor:  pet.Defensor,
			Victima:   pet.Victima,
		},
		Acusacion:      pet.Acusacion,
		Hechos:         pet.Hechos,
		Pruebas:        pruebas,
		JuezAsignado:   juez,
		NivelRequerido: nivel,
		Estado:         expedientes.EstadoPendiente,
		CreadoEn:       time.Now(),
	}
	if err := s.gestionExp.Crear(exp); err != nil {
		responderError(w, http.StatusConflict, "no se pudo crear el expediente")
		return
	}

	if s.auditoria != nil {
		s.auditoria.Registrar(auditoria.Evento{
			Marca:            time.Now(),
			Tipo:             "expediente_asignado",
			Sujeto:           juez,
			EstadoValidacion: exp.ID,
		})
	}
	// La respuesta NO incluye al juez sorteado: la identidad del ponente se
	// oculta a secretaría (jueces sin rostro, SEC-13/16). La asignación queda
	// en el almacén (el juez la ve en su bandeja) y en la traza de auditoría.
	responderJSON(w, http.StatusCreated, map[string]string{
		"id":     exp.ID,
		"numero": exp.Numero,
		"estado": string(exp.Estado),
	})
}

// expedientesRecientes lista las últimas causas ingresadas, para que la
// secretaría (que las gestiona) las consulte y abra el hilo de mensajería de
// cualquiera sin memorizar identificadores. La respuesta NO incluye al juez
// asignado (reserva de identidad del ponente). Deniega a cualquier rol sin
// `gestionar_expedientes`.
func (s *Servidor) expedientesRecientes(w http.ResponseWriter, r *http.Request) {
	if s.gestionExp == nil {
		responderError(w, http.StatusServiceUnavailable, "gestión de expedientes no disponible")
		return
	}
	var pet peticionMisExpedientes
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	_, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if err := acceso.Autorizar(rol, acceso.FuncGestionarExpedientes); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para gestionar causas")
		return
	}
	vista := make([]resumenExpediente, 0)
	for _, e := range s.gestionExp.Recientes(50) {
		vista = append(vista, resumenExpediente{
			ID:        e.ID,
			Numero:    e.Numero,
			Tipo:      e.Tipo,
			Procesado: e.Partes.Procesado,
			Estado:    string(e.Estado),
		})
	}
	responderJSON(w, http.StatusOK, vista)
}

type peticionMisExpedientes struct {
	Sesion tokenSesion `json:"sesion"`
}

type resumenExpediente struct {
	ID        string `json:"id"`
	Numero    string `json:"numero"`
	Tipo      string `json:"tipo"`
	Procesado string `json:"procesado"`
	Estado    string `json:"estado"`
}

// misExpedientes lista las causas asignadas al juez de la sesión, aplicando el
// control de acceso por nivel (SEC-06): solo se devuelven las que el juez está
// habilitado a ver.
func (s *Servidor) misExpedientes(w http.ResponseWriter, r *http.Request) {
	if s.gestionExp == nil || s.expedientes == nil {
		responderError(w, http.StatusServiceUnavailable, "expedientes no disponibles")
		return
	}
	var pet peticionMisExpedientes
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	sujeto, rol, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if err := acceso.Autorizar(rol, acceso.FuncConsultarExpediente); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para consultar expedientes")
		return
	}
	nivel := s.expedientes.NivelDe(sujeto)
	vista := make([]resumenExpediente, 0)
	for _, e := range s.gestionExp.DeJuez(sujeto) {
		sol := expedientes.Solicitante{Sujeto: sujeto, Rol: rol, Nivel: nivel}
		if expedientes.Autorizar(e, sol) == nil {
			vista = append(vista, resumenExpediente{
				ID:        e.ID,
				Numero:    e.Numero,
				Tipo:      e.Tipo,
				Procesado: e.Partes.Procesado,
				Estado:    string(e.Estado),
			})
		}
	}
	responderJSON(w, http.StatusOK, vista)
}

type peticionProvision struct {
	Sesion        tokenSesion `json:"sesion"`
	Identificador string      `json:"identificador"`
	Rol           string      `json:"rol"`
	Nivel         int         `json:"nivel"` // solo si rol = juez
}

// provisionarUsuario da de alta una cuenta y le asigna un rol (provisioning por
// el Administrador). La asignación de rol pasa por GestorRoles, que aplica la
// separación de funciones y deja traza (RF-01 criterio 3).
func (s *Servidor) provisionarUsuario(w http.ResponseWriter, r *http.Request) {
	if s.altaCuentas == nil || s.gestorRoles == nil {
		responderError(w, http.StatusServiceUnavailable, "provisioning no disponible")
		return
	}
	var pet peticionProvision
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	_, rolActor, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if err := acceso.Autorizar(rolActor, acceso.FuncGestionarUsuarios); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para gestionar usuarios")
		return
	}
	if strings.TrimSpace(pet.Identificador) == "" {
		responderError(w, http.StatusBadRequest, "se requiere el identificador de la cuenta")
		return
	}
	nuevoRol := acceso.Rol(pet.Rol)

	// Asignación de rol primero (valida rol y permiso del actor, y audita). Si el
	// rol es inválido no se registra la identidad, evitando cuentas huérfanas.
	if err := s.gestorRoles.CambiarRol(rolActor, pet.Identificador, nuevoRol); err != nil {
		switch {
		case errors.Is(err, acceso.ErrRolDesconocido):
			responderError(w, http.StatusBadRequest, "rol desconocido")
		default:
			responderError(w, http.StatusForbidden, "no autorizado a asignar roles")
		}
		return
	}
	s.altaCuentas.Registrar(pet.Identificador)

	// Un juez necesita además su habilitación de nivel (para el sorteo y SEC-06).
	if nuevoRol == acceso.RolJuez && s.gestionExp != nil {
		nivel, err := nivelDesde(pet.Nivel)
		if err != nil {
			responderError(w, http.StatusBadRequest, "nivel de habilitación inválido para el juez")
			return
		}
		s.gestionExp.RegistrarJuez(pet.Identificador, nivel)
	}
	responderJSON(w, http.StatusCreated, map[string]string{
		"identificador": pet.Identificador,
		"rol":           string(nuevoRol),
		"estado":        "provisionado",
	})
}

type peticionBaja struct {
	Sesion        tokenSesion `json:"sesion"`
	Identificador string      `json:"identificador"`
}

// darDeBajaUsuario retira una cuenta del sistema (des-provisioning por el
// Administrador): rol, Padrón y —si es juez— padrón de habilitaciones, con
// RE-SORTEO de sus causas pendientes entre los jueces que quedan. La operación
// FALLA CERRADA sin mutar nada si alguna causa pendiente quedaría sin juez
// habilitado (409): primero se provisiona el reemplazo, luego se da la baja.
// Un administrador no puede darse de baja a sí mismo (ancla anti-bloqueo:
// siempre queda al menos un administrador). Las causas resueltas no se tocan
// (registro histórico). Todo queda auditado.
func (s *Servidor) darDeBajaUsuario(w http.ResponseWriter, r *http.Request) {
	if s.bajaCuentas == nil || s.bajaRoles == nil {
		responderError(w, http.StatusServiceUnavailable, "baja de cuentas no disponible")
		return
	}
	var pet peticionBaja
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}
	actor, rolActor, ok := s.verificarSesionYRol(w, pet.Sesion)
	if !ok {
		return
	}
	if err := acceso.Autorizar(rolActor, acceso.FuncGestionarUsuarios); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para gestionar usuarios")
		return
	}
	objetivo := strings.TrimSpace(pet.Identificador)
	if objetivo == "" {
		responderError(w, http.StatusBadRequest, "se requiere el identificador de la cuenta")
		return
	}
	if objetivo == actor {
		responderError(w, http.StatusBadRequest, "no puedes dar de baja tu propia cuenta")
		return
	}
	rolObjetivo, existe := s.almacenRoles.RolDe(objetivo)
	if !existe {
		responderError(w, http.StatusNotFound, "la cuenta no existe en el padrón")
		return
	}

	// Si es juez, planificar el re-sorteo de TODAS sus causas pendientes ANTES
	// de mutar nada: si alguna queda sin candidato, la baja se rechaza entera.
	type reasignacion struct {
		expedienteID string
		nuevoJuez    string
	}
	var plan []reasignacion
	if rolObjetivo == acceso.RolJuez && s.gestionExp != nil {
		for _, exp := range s.gestionExp.DeJuez(objetivo) {
			if exp.Estado != expedientes.EstadoPendiente {
				continue
			}
			candidatos := make([]string, 0)
			for _, j := range s.gestionExp.JuecesElegibles(exp.NivelRequerido) {
				if j != objetivo {
					candidatos = append(candidatos, j)
				}
			}
			nuevo, err := expedientes.Sortear(candidatos, s.fuenteSorteo)
			if err != nil {
				responderError(w, http.StatusConflict,
					"la cuenta tiene causas pendientes sin juez de reemplazo habilitado; provisiona otro juez del nivel antes de la baja")
				return
			}
			plan = append(plan, reasignacion{expedienteID: exp.ID, nuevoJuez: nuevo})
		}
		// Primero fuera del padrón de habilitaciones (ya no es elegible ni
		// conserva nivel de acceso), luego las reasignaciones planificadas.
		s.gestionExp.QuitarJuez(objetivo)
		for _, p := range plan {
			if err := s.gestionExp.Reasignar(p.expedienteID, p.nuevoJuez); err != nil {
				responderError(w, http.StatusInternalServerError, "no se pudo reasignar una causa pendiente")
				return
			}
			if s.auditoria != nil {
				s.auditoria.Registrar(auditoria.Evento{
					Marca:            time.Now(),
					Tipo:             "expediente_reasignado",
					Sujeto:           p.nuevoJuez,
					EstadoValidacion: p.expedienteID,
				})
			}
		}
	}

	s.bajaRoles.QuitarRol(objetivo)
	s.bajaCuentas.Eliminar(objetivo)
	if s.auditoria != nil {
		s.auditoria.Registrar(auditoria.Evento{
			Marca:            time.Now(),
			Tipo:             "cuenta_baja",
			Sujeto:           objetivo,
			EstadoValidacion: string(rolObjetivo),
		})
	}
	responderJSON(w, http.StatusOK, map[string]any{
		"identificador":      objetivo,
		"rol_anterior":       string(rolObjetivo),
		"causas_reasignadas": len(plan),
		"estado":             "baja",
	})
}

// nivelDesde traduce el nivel numérico de la petición al tipo del dominio,
// rechazando valores fuera del rango público/reservado/secreto.
func nivelDesde(n int) (expedientes.NivelAutorizacion, error) {
	switch expedientes.NivelAutorizacion(n) {
	case expedientes.NivelPublico, expedientes.NivelReservado, expedientes.NivelSecreto:
		return expedientes.NivelAutorizacion(n), nil
	default:
		return 0, errors.New("nivel de autorización fuera de rango")
	}
}
