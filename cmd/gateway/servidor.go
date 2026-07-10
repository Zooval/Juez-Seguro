package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/gobernanza"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/oidc"
	"juezseguro/core/internal/sesion"
	"juezseguro/core/internal/transito"
)

// AlmacenExpedientes resuelve un expediente y el nivel de autorización de un
// sujeto, para el control de acceso de SEC-06. Lo implementa main (Padrón/BD).
type AlmacenExpedientes interface {
	Expediente(id string) (expedientes.Expediente, bool)
	NivelDe(sujeto string) expedientes.NivelAutorizacion
}

// GestionExpedientes administra el ciclo de la causa: alta (Secretario), listado
// por juez (SEC-06), padrón de jueces elegibles para el sorteo de asignación, y
// la baja de un juez con reasignación de sus causas (des-provisioning).
type GestionExpedientes interface {
	Crear(exp expedientes.Expediente) error
	DeJuez(sujeto string) []expedientes.Expediente
	// Recientes lista las últimas causas ingresadas (para la secretaría, que las
	// gestiona). NO expone al juez asignado (reserva de identidad del ponente).
	Recientes(limite int) []expedientes.Expediente
	JuecesElegibles(nivel expedientes.NivelAutorizacion) []string
	RegistrarJuez(sujeto string, nivel expedientes.NivelAutorizacion)
	// QuitarJuez retira al juez del padrón de habilitaciones: deja de ser
	// elegible para sorteos y pierde su nivel de acceso (SEC-06).
	QuitarJuez(sujeto string)
	// Reasignar cambia el juez asignado de una causa (re-sorteo tras una baja).
	Reasignar(id string, nuevoJuez string) error
	// MarcarResuelto cierra el ciclo de la causa cuando el juez emite su
	// sentencia (pendiente → resuelto).
	MarcarResuelto(id string) error
}

// AltaCuentas da de alta una identidad en el Padrón (provisioning por el
// administrador). La asignación de rol va aparte, por GestorRoles (con traza).
type AltaCuentas interface {
	Registrar(identificador string)
}

// BajaCuentas elimina una identidad del Padrón (des-provisioning). La cuenta
// deja de identificarse; el acceso en el proveedor de identidad (Entra) se
// revoca aparte, en el directorio.
type BajaCuentas interface {
	Eliminar(identificador string)
}

// BajaRoles retira el rol vigente de un sujeto (sin rol no se autoriza ninguna
// función: denegación por defecto, SEC-01).
type BajaRoles interface {
	QuitarRol(sujeto string)
}

// Publicador encola un mensaje para procesamiento asíncrono. Lo implementa el
// flujo JetStream; se inyecta opcionalmente para habilitar la emisión de fallos.
type Publicador interface {
	Publicar(asunto string, datos []byte) error
}

// Servidor es la frontera (gateway): une la identificación inicial (SEC-02), la
// emisión y verificación de credenciales de sesión (SEC-04), el bloqueo por
// intentos fallidos (SEC-05) y el control de acceso por rol (SEC-01). Sus
// dependencias son interfaces; los almacenes concretos (Padrón, KV de nonces) los
// inyecta main.
type Servidor struct {
	identificador *identidad.Servicio
	autenticador  *sesion.Autenticador
	control       *acceso.ControlIntentos
	almacenRoles  acceso.AlmacenRoles
	publicador    Publicador // opcional; nil deshabilita POST /fallos
	asuntoEntrada string
	auditoria     auditoria.Registro // opcional; nil deshabilita POST /auditoria
	expedientes   AlmacenExpedientes // opcional; nil deshabilita POST /expediente
	gestionExp    GestionExpedientes // opcional; nil deshabilita alta/listado de causas
	altaCuentas   AltaCuentas        // opcional; nil deshabilita provisioning
	bajaCuentas   BajaCuentas        // opcional; nil deshabilita la baja de cuentas
	bajaRoles     BajaRoles          // opcional; nil deshabilita la baja de cuentas
	mensajes      AlmacenMensajes    // opcional; nil deshabilita la mensajería del despacho
	gestorRoles   *acceso.GestorRoles
	// politicaGobernanza guarda la política multifirma de cambios críticos (SEC-30);
	// nil deshabilita POST /gobernanza/cambio-critico (503).
	politicaGobernanza *gobernanza.Politica
	// oidc habilita el login institucional OpenID Connect (Entra ID); nil
	// deshabilita /oauth/* (503). oidcRutaExito es la ruta relativa a la que se
	// redirige tras el login con la sesión en el fragmento.
	oidc          *oidc.Autenticador
	oidcRutaExito string
	fuenteSorteo  expedientes.FuenteAleatoria // por defecto FuenteCripto
	// dominiosPermitidos restringe la identificación a cuentas institucionales
	// (allowlist por dominio de correo). Vacío = sin restricción (desarrollo).
	dominiosPermitidos []string
	// identificacionClasica habilita el endpoint /identificacion (solo
	// identificador, sin secreto). En producción se apaga para forzar OIDC.
	identificacionClasica bool
}

// NuevoServidor arma el gateway con sus dependencias. La identificación clásica
// queda habilitada por defecto (desarrollo y bootstrap); se apaga con
// ConIdentificacionClasica(false).
func NuevoServidor(id *identidad.Servicio, auth *sesion.Autenticador, control *acceso.ControlIntentos, roles acceso.AlmacenRoles) *Servidor {
	return &Servidor{
		identificador:         id,
		autenticador:          auth,
		control:               control,
		almacenRoles:          roles,
		identificacionClasica: true,
	}
}

// ConIdentificacionClasica habilita o deshabilita el endpoint /identificacion
// (login solo-identificador, sin secreto). En producción, con OIDC operativo, se
// deshabilita para cerrar la vía de suplantación de cuentas conocidas.
func (s *Servidor) ConIdentificacionClasica(habilitada bool) *Servidor {
	s.identificacionClasica = habilitada
	return s
}

// ConPublicador habilita la emisión de fallos encolándolos en el asunto dado.
func (s *Servidor) ConPublicador(p Publicador, asunto string) *Servidor {
	s.publicador = p
	s.asuntoEntrada = asunto
	return s
}

// ConAuditoria habilita la consulta de logs (SEC-20) sobre el registro dado.
func (s *Servidor) ConAuditoria(r auditoria.Registro) *Servidor {
	s.auditoria = r
	return s
}

// ConExpedientes habilita la consulta de expedientes con control de acceso (SEC-06).
func (s *Servidor) ConExpedientes(a AlmacenExpedientes) *Servidor {
	s.expedientes = a
	return s
}

// ConGestionExpedientes habilita el alta/listado de causas y el sorteo de
// asignación. Usa FuenteCripto por defecto para el sorteo (impredecible).
func (s *Servidor) ConGestionExpedientes(g GestionExpedientes) *Servidor {
	s.gestionExp = g
	if s.fuenteSorteo == nil {
		s.fuenteSorteo = expedientes.FuenteCripto{}
	}
	return s
}

// ConProvisioning habilita el alta de cuentas y la asignación de rol auditada
// (administrador). El gestor de roles aplica la separación de funciones y deja
// traza (RF-01 criterio 3).
func (s *Servidor) ConProvisioning(alta AltaCuentas, gestor *acceso.GestorRoles) *Servidor {
	s.altaCuentas = alta
	s.gestorRoles = gestor
	return s
}

// ConBaja habilita la baja de cuentas (des-provisioning por el administrador):
// retiro del Padrón, del rol y —si es juez— del padrón de habilitaciones, con
// re-sorteo de sus causas pendientes.
func (s *Servidor) ConBaja(cuentas BajaCuentas, roles BajaRoles) *Servidor {
	s.bajaCuentas = cuentas
	s.bajaRoles = roles
	return s
}

// ConMensajes habilita la mensajería del despacho (hilo por causa entre la
// secretaría y el juez ponente, con remitentes por función y cifrado en reposo).
func (s *Servidor) ConMensajes(a AlmacenMensajes) *Servidor {
	s.mensajes = a
	return s
}

// ConGobernanza habilita el guardián multifirma de cambios críticos (SEC-30) con
// la política dada (aprobadores autorizados + umbral m-de-n).
func (s *Servidor) ConGobernanza(p gobernanza.Politica) *Servidor {
	s.politicaGobernanza = &p
	return s
}

// ConOIDC habilita el login institucional OpenID Connect. rutaExito debe ser una
// ruta relativa del propio sitio (anti open-redirect); si no lo es, se usa "/".
func (s *Servidor) ConOIDC(a *oidc.Autenticador, rutaExito string) *Servidor {
	s.oidc = a
	if !rutaExitoValida(rutaExito) {
		rutaExito = "/"
	}
	s.oidcRutaExito = rutaExito
	return s
}

// ConFuenteSorteo sustituye la fuente de aleatoriedad del sorteo (para pruebas
// deterministas).
func (s *Servidor) ConFuenteSorteo(f expedientes.FuenteAleatoria) *Servidor {
	s.fuenteSorteo = f
	return s
}

// ConDominios restringe la identificación a cuentas cuyo dominio de correo esté
// en la allowlist institucional (p. ej. "epn.edu.ec"). Lista vacía = sin
// restricción (desarrollo). El servidor es la autoridad: el cliente valida el
// dominio solo para la experiencia de usuario.
func (s *Servidor) ConDominios(dominios []string) *Servidor {
	s.dominiosPermitidos = dominios
	return s
}

// dominioAceptado indica si el identificador pertenece a un dominio permitido.
func (s *Servidor) dominioAceptado(identificador string) bool {
	if len(s.dominiosPermitidos) == 0 {
		return true
	}
	at := strings.LastIndex(identificador, "@")
	if at < 0 {
		return false
	}
	dominio := strings.ToLower(identificador[at+1:])
	for _, d := range s.dominiosPermitidos {
		if dominio == strings.ToLower(strings.TrimSpace(d)) {
			return true
		}
	}
	return false
}

// Rutas registra los endpoints del gateway. Toda petición pasa primero por la
// depuración de metadatos de red (SEC-26).
func (s *Servidor) Rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("POST /identificacion", s.identificar)
	mux.HandleFunc("POST /accion", s.accion)
	mux.HandleFunc("POST /fallos", s.emitirFallo)
	mux.HandleFunc("POST /auditoria", s.consultarAuditoria)
	mux.HandleFunc("POST /expediente", s.consultarExpediente)
	mux.HandleFunc("POST /expedientes", s.crearExpediente)
	mux.HandleFunc("POST /expedientes/recientes", s.expedientesRecientes)
	mux.HandleFunc("POST /mis-expedientes", s.misExpedientes)
	mux.HandleFunc("POST /usuarios", s.provisionarUsuario)
	mux.HandleFunc("POST /usuarios/baja", s.darDeBajaUsuario)
	mux.HandleFunc("POST /mensajes", s.enviarMensaje)
	mux.HandleFunc("POST /mensajes/hilo", s.hiloMensajes)
	mux.HandleFunc("POST /gobernanza/cambio-critico", s.cambioCritico)
	mux.HandleFunc("GET /oauth/login", s.oauthLogin)
	mux.HandleFunc("GET /oauth/callback", s.oauthCallback)
	mux.HandleFunc("POST /mi-perfil", s.miPerfil)
	return conDepuracion(mux)
}

type peticionExpediente struct {
	Sesion tokenSesion `json:"sesion"`
	ID     string      `json:"id"`
}

// consultarExpediente implementa SEC-06: verifica la sesión y aplica el control
// de acceso al expediente (rol, asignación y nivel). Deniega con 403 si el
// solicitante no está autorizado; 404 si el expediente no existe.
func (s *Servidor) consultarExpediente(w http.ResponseWriter, r *http.Request) {
	if s.expedientes == nil {
		responderError(w, http.StatusServiceUnavailable, "expedientes no disponibles")
		return
	}

	var pet peticionExpediente
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}

	firma, err := hex.DecodeString(pet.Sesion.Firma)
	if err != nil {
		responderError(w, http.StatusBadRequest, "firma de sesión inválida")
		return
	}
	if err := s.autenticador.Verificar(sesion.TokenSesion{Sujeto: pet.Sesion.Sujeto, Nonce: pet.Sesion.Nonce, Expira: pet.Sesion.Expira, Firma: firma}); err != nil {
		responderError(w, http.StatusUnauthorized, "credencial de sesión inválida")
		return
	}

	rol, ok := s.almacenRoles.RolDe(pet.Sesion.Sujeto)
	if !ok {
		responderError(w, http.StatusForbidden, "sin rol asignado")
		return
	}
	exp, ok := s.expedientes.Expediente(pet.ID)
	if !ok {
		responderError(w, http.StatusNotFound, "expediente no encontrado")
		return
	}

	solicitante := expedientes.Solicitante{
		Sujeto: pet.Sesion.Sujeto,
		Rol:    rol,
		Nivel:  s.expedientes.NivelDe(pet.Sesion.Sujeto),
	}
	if err := expedientes.Autorizar(exp, solicitante); err != nil {
		// SEC-06: denegación uniforme sin revelar el motivo exacto al solicitante.
		responderError(w, http.StatusForbidden, "acceso denegado al expediente")
		return
	}
	responderJSON(w, http.StatusOK, detalleDe(exp))
}

// detalleExpediente es la vista que el juez revisa antes de dictar (modelo
// COIP). No contiene identidad del juez (anonimato).
type detalleExpediente struct {
	ID        string   `json:"id"`
	Numero    string   `json:"numero"`
	Tipo      string   `json:"tipo"`
	Delito    string   `json:"delito"`
	Fiscalia  string   `json:"fiscalia"`
	Procesado string   `json:"procesado"`
	Defensor  string   `json:"defensor"`
	Victima   string   `json:"victima"`
	Acusacion string   `json:"acusacion"`
	Hechos    string   `json:"hechos"`
	Pruebas   []string `json:"pruebas"`
	Estado    string   `json:"estado"`
}

func detalleDe(e expedientes.Expediente) detalleExpediente {
	return detalleExpediente{
		ID:        e.ID,
		Numero:    e.Numero,
		Tipo:      e.Tipo,
		Delito:    e.Delito,
		Fiscalia:  e.Partes.Fiscalia,
		Procesado: e.Partes.Procesado,
		Defensor:  e.Partes.Defensor,
		Victima:   e.Partes.Victima,
		Acusacion: e.Acusacion,
		Hechos:    e.Hechos,
		Pruebas:   e.Pruebas,
		Estado:    string(e.Estado),
	}
}

// conDepuracion aplica SEC-26: elimina de cada petición entrante los metadatos de
// red (IP de origen y huellas del navegador) y anonimiza la dirección de origen
// ANTES de que cualquier handler la procese, de modo que esos metadatos no puedan
// reenviarse a los microservicios ni quedar en registros.
func conDepuracion(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		transito.Depurar(r.Header)
		r.RemoteAddr = transito.DireccionAnonimizada
		siguiente.ServeHTTP(w, r)
	})
}

type peticionEmitirFallo struct {
	Sesion tokenSesion          `json:"sesion"`
	Fallo  contracts.SobreFallo `json:"fallo"`
	// ExpedienteID (opcional) cierra el ciclo de la causa: si viene, el gateway
	// verifica que la causa esté asignada al emisor y pendiente, y la marca
	// resuelta tras encolar el fallo. Viaja FUERA del sobre: el backend nunca
	// inspecciona el documento para deducirla.
	ExpedienteID string `json:"expediente_id"`
}

// emitirFallo autoriza la emisión (sesión válida + rol juez) y encola el fallo
// firmado para su validación y persistencia asíncronas. No verifica la firma de
// grupo: eso es trabajo del validador.
func (s *Servidor) emitirFallo(w http.ResponseWriter, r *http.Request) {
	if s.publicador == nil {
		responderError(w, http.StatusServiceUnavailable, "mensajería no disponible")
		return
	}

	var pet peticionEmitirFallo
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}

	firma, err := hex.DecodeString(pet.Sesion.Firma)
	if err != nil {
		responderError(w, http.StatusBadRequest, "firma de sesión inválida")
		return
	}
	if err := s.autenticador.Verificar(sesion.TokenSesion{Sujeto: pet.Sesion.Sujeto, Nonce: pet.Sesion.Nonce, Expira: pet.Sesion.Expira, Firma: firma}); err != nil {
		responderError(w, http.StatusUnauthorized, "credencial de sesión inválida")
		return
	}

	rol, ok := s.almacenRoles.RolDe(pet.Sesion.Sujeto)
	if !ok {
		responderError(w, http.StatusForbidden, "sin rol asignado")
		return
	}
	if err := acceso.Autorizar(rol, acceso.FuncEmitirFallo); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para emitir fallos")
		return
	}

	// Cierre del ciclo de la causa: si el emisor refiere un expediente, debe
	// existir, estar asignado a ÉL y seguir pendiente. Se valida ANTES de
	// encolar para que un fallo sobre una causa ajena o ya resuelta no viaje.
	if pet.ExpedienteID != "" {
		if s.expedientes == nil || s.gestionExp == nil {
			responderError(w, http.StatusServiceUnavailable, "expedientes no disponibles")
			return
		}
		exp, existe := s.expedientes.Expediente(pet.ExpedienteID)
		if !existe {
			responderError(w, http.StatusNotFound, "la causa referida no existe")
			return
		}
		if exp.JuezAsignado != pet.Sesion.Sujeto {
			responderError(w, http.StatusForbidden, "la causa no está asignada al emisor")
			return
		}
		if exp.Estado != expedientes.EstadoPendiente {
			responderError(w, http.StatusConflict, "la causa ya fue resuelta")
			return
		}
	}

	datos, err := pet.Fallo.Serializar()
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo serializar el fallo")
		return
	}
	if err := s.publicador.Publicar(s.asuntoEntrada, datos); err != nil {
		responderError(w, http.StatusBadGateway, "no se pudo encolar el fallo")
		return
	}
	// Con el fallo ya encolado, la causa se marca resuelta (pendiente→resuelto)
	// y queda la traza. Un error aquí se responde explícito: el fallo viaja
	// igual (el ledger es la fuente de verdad), pero el operador debe saberlo.
	if pet.ExpedienteID != "" {
		if err := s.gestionExp.MarcarResuelto(pet.ExpedienteID); err != nil {
			responderError(w, http.StatusInternalServerError, "el fallo quedó encolado pero la causa no pudo marcarse resuelta")
			return
		}
		if s.auditoria != nil {
			s.auditoria.Registrar(auditoria.Evento{
				Marca:            time.Now(),
				Tipo:             "expediente_resuelto",
				Sujeto:           pet.Sesion.Sujeto,
				EstadoValidacion: pet.ExpedienteID,
			})
		}
	}
	// Traza de auditoría consultable (SEC-20): la emisión queda registrada con su
	// estado para que el auditor pueda filtrarla luego.
	if s.auditoria != nil {
		s.auditoria.Registrar(auditoria.Evento{
			Marca:            time.Now(),
			Tipo:             "fallo_emitido",
			Sujeto:           pet.Sesion.Sujeto,
			EstadoValidacion: "encolado",
		})
	}
	responderJSON(w, http.StatusAccepted, map[string]string{"estado": "encolado", "id": pet.Fallo.Nonce})
}

type peticionAuditoria struct {
	Sesion tokenSesion     `json:"sesion"`
	Filtro filtroAuditoria `json:"filtro"`
}

type filtroAuditoria struct {
	Desde            string `json:"desde"`             // RFC3339 opcional
	Hasta            string `json:"hasta"`             // RFC3339 opcional
	Tipo             string `json:"tipo"`              // opcional
	EstadoValidacion string `json:"estado_validacion"` // opcional
}

// consultarAuditoria implementa SEC-20: solo el rol auditor puede consultar los
// logs; cualquier otro rol se deniega (403). El auditor filtra por fecha, tipo de
// evento y estado de validación.
func (s *Servidor) consultarAuditoria(w http.ResponseWriter, r *http.Request) {
	if s.auditoria == nil {
		responderError(w, http.StatusServiceUnavailable, "auditoría no disponible")
		return
	}

	var pet peticionAuditoria
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}

	firma, err := hex.DecodeString(pet.Sesion.Firma)
	if err != nil {
		responderError(w, http.StatusBadRequest, "firma de sesión inválida")
		return
	}
	if err := s.autenticador.Verificar(sesion.TokenSesion{Sujeto: pet.Sesion.Sujeto, Nonce: pet.Sesion.Nonce, Expira: pet.Sesion.Expira, Firma: firma}); err != nil {
		responderError(w, http.StatusUnauthorized, "credencial de sesión inválida")
		return
	}

	rol, ok := s.almacenRoles.RolDe(pet.Sesion.Sujeto)
	if !ok {
		responderError(w, http.StatusForbidden, "sin rol asignado")
		return
	}
	// SEC-20/SEC-01: solo el rol auditor consulta logs; el resto se deniega.
	if err := acceso.Autorizar(rol, acceso.FuncConsultarLogs); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para consultar logs")
		return
	}

	filtro, err := construirFiltro(pet.Filtro)
	if err != nil {
		responderError(w, http.StatusBadRequest, "filtro de auditoría inválido")
		return
	}
	responderJSON(w, http.StatusOK, s.auditoria.Consultar(filtro))
}

// construirFiltro traduce el filtro de la petición al del dominio, parseando las
// fechas RFC3339 (opcionales).
func construirFiltro(f filtroAuditoria) (auditoria.Filtro, error) {
	filtro := auditoria.Filtro{Tipo: f.Tipo, EstadoValidacion: f.EstadoValidacion}
	if f.Desde != "" {
		desde, err := time.Parse(time.RFC3339, f.Desde)
		if err != nil {
			return auditoria.Filtro{}, err
		}
		filtro.Desde = desde
	}
	if f.Hasta != "" {
		hasta, err := time.Parse(time.RFC3339, f.Hasta)
		if err != nil {
			return auditoria.Filtro{}, err
		}
		filtro.Hasta = hasta
	}
	return filtro, nil
}

func (s *Servidor) salud(w http.ResponseWriter, _ *http.Request) {
	responderJSON(w, http.StatusOK, map[string]string{"estado": "ok"})
}

type peticionIdentificacion struct {
	Identificador string `json:"identificador"`
}

type tokenSesion struct {
	Sujeto string `json:"sujeto"`
	Nonce  string `json:"nonce"`
	Expira int64  `json:"expira"` // Unix segundos; firmado
	Firma  string `json:"firma"`  // hex
}

// emitirSesion crea una credencial de sesión reutilizable para el sujeto, con
// caducidad firmada (SEC-04). La usan la identificación clásica y el callback
// OIDC.
func (s *Servidor) emitirSesion(sujeto string) tokenSesion {
	nonce := nonceAleatorio()
	expira := time.Now().Add(sesion.TTLSesion).Unix()
	firma := s.autenticador.Firmar(sujeto, nonce, expira)
	return tokenSesion{
		Sujeto: sujeto,
		Nonce:  nonce,
		Expira: expira,
		Firma:  hex.EncodeToString(firma),
	}
}

// identificar resuelve la identificación inicial, aplicando el bloqueo temporal
// (SEC-05) y sin revelar si la cuenta existe (SEC-02). Si la identidad es válida,
// emite una credencial de sesión firmada (SEC-04).
func (s *Servidor) identificar(w http.ResponseWriter, r *http.Request) {
	// Endurecimiento: si la identificación clásica está deshabilitada (producción
	// con OIDC), este camino no existe para el cliente.
	if !s.identificacionClasica {
		responderError(w, http.StatusNotFound, "no disponible")
		return
	}
	var pet peticionIdentificacion
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}

	if s.control.EstaBloqueado(pet.Identificador) {
		responderError(w, http.StatusTooManyRequests, acceso.MensajeGenerico)
		return
	}

	// Allowlist de dominio institucional. Un dominio no permitido se trata como
	// una denegación genérica para no revelar la política ni la existencia de la
	// cuenta (SEC-02 anti-enumeración) y cuenta para el bloqueo (SEC-05).
	if !s.dominioAceptado(pet.Identificador) {
		if s.control.RegistrarFallo(pet.Identificador) {
			responderError(w, http.StatusTooManyRequests, acceso.MensajeGenerico)
		} else {
			responderError(w, http.StatusUnauthorized, identidad.MensajeGenerico)
		}
		return
	}

	switch s.identificador.Identificar(pet.Identificador) {
	case identidad.RequiereIdentificacion:
		responderError(w, http.StatusBadRequest, "se requiere identificación")
	case identidad.Denegado:
		if s.control.RegistrarFallo(pet.Identificador) {
			responderError(w, http.StatusTooManyRequests, acceso.MensajeGenerico)
		} else {
			responderError(w, http.StatusUnauthorized, identidad.MensajeGenerico)
		}
	case identidad.Identificado:
		s.control.RegistrarExito(pet.Identificador)
		responderJSON(w, http.StatusOK, s.emitirSesion(pet.Identificador))
	}
}

type peticionAccion struct {
	Sujeto  string `json:"sujeto"`
	Nonce   string `json:"nonce"`
	Expira  int64  `json:"expira"`
	Firma   string `json:"firma"` // hex
	Funcion string `json:"funcion"`
}

// accion ejecuta una función protegida: verifica la credencial de sesión (SEC-04)
// y autoriza por rol (SEC-01). Una credencial alterada o reutilizada se rechaza;
// un rol sin permiso para la función se deniega.
func (s *Servidor) accion(w http.ResponseWriter, r *http.Request) {
	var pet peticionAccion
	if err := decodificar(w, r, &pet); err != nil {
		responderError(w, http.StatusBadRequest, "petición inválida")
		return
	}

	firma, err := hex.DecodeString(pet.Firma)
	if err != nil {
		responderError(w, http.StatusBadRequest, "firma inválida")
		return
	}
	token := sesion.TokenSesion{Sujeto: pet.Sujeto, Nonce: pet.Nonce, Expira: pet.Expira, Firma: firma}
	if err := s.autenticador.Verificar(token); err != nil {
		switch {
		case errors.Is(err, sesion.ErrExpirada):
			responderError(w, http.StatusUnauthorized, "sesión expirada; vuelva a autenticarse")
		case errors.Is(err, sesion.ErrTokenAlterado):
			responderError(w, http.StatusUnauthorized, "credencial de sesión inválida")
		default:
			responderError(w, http.StatusBadRequest, "credencial incompleta")
		}
		return
	}

	rol, ok := s.almacenRoles.RolDe(pet.Sujeto)
	if !ok {
		responderError(w, http.StatusForbidden, "sin rol asignado")
		return
	}
	if err := acceso.Autorizar(rol, acceso.Funcion(pet.Funcion)); err != nil {
		responderError(w, http.StatusForbidden, "el rol no está autorizado para esta función")
		return
	}
	responderJSON(w, http.StatusOK, map[string]string{
		"estado":  "autorizado",
		"rol":     string(rol),
		"funcion": pet.Funcion,
	})
}

func nonceAleatorio() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func decodificar(w http.ResponseWriter, r *http.Request, destino any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(destino)
}

func responderJSON(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func responderError(w http.ResponseWriter, codigo int, mensaje string) {
	responderJSON(w, codigo, map[string]string{"error": mensaje})
}
