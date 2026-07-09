// Comando gateway: la frontera del sistema. Une identificación (SEC-02),
// credenciales de sesión (SEC-04), bloqueo por intentos (SEC-05) y control de
// acceso por rol (SEC-01). La clave HMAC de sesión proviene de variable de
// entorno (nunca incrustada). Los almacenes son en memoria para desarrollo; en
// producción se reemplazan por el Padrón, el KV de NATS y la auditoría.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/cifrado"
	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/gobernanza"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/mensajeria"
	"juezseguro/core/internal/oidc"
	"juezseguro/core/internal/sesion"
)

func main() {
	clave := requerirEnv("GATEWAY_CLAVE_HMAC")
	puerto := envODefault("GATEWAY_PUERTO", "8080")

	nonces := &noncesMemoria{}

	// Almacenes del Padrón (cuentas/roles/expedientes/auditoría): PostgreSQL
	// persistente si GATEWAY_PADRON_DSN está configurado; en memoria (solo
	// desarrollo) si no.
	repoPadron, altaCuentas, bajaCuentas, almacenRoles, bajaRoles, almacenExp, gestionExp, almacenMensajes, registro, cierrePadron := almacenesDesdeEnv()
	if cierrePadron != nil {
		defer cierrePadron()
	}

	// Registro de auditoría consultable (SEC-20): los eventos de sesión y los
	// bloqueos se vuelcan aquí (además del log) para que el auditor los consulte.
	// Con el Padrón persistente, el historial SOBREVIVE a los reinicios.
	sink := sinkAuditoria{registro: registro}

	identificador := identidad.NuevoServicio(repoPadron)
	autenticador := sesion.NuevoAutenticador([]byte(clave), nonces, sink)
	control := acceso.NuevoControlIntentos(time.Now, sink)
	// Gestor de roles con traza de auditoría: el administrador asigna roles y cada
	// cambio queda registrado (RF-01 criterio 3).
	gestorRoles := acceso.NuevoGestorRoles(almacenRoles, sink)

	servidor := NuevoServidor(identificador, autenticador, control, almacenRoles).
		ConAuditoria(registro).
		ConExpedientes(almacenExp).
		ConGestionExpedientes(gestionExp).
		ConProvisioning(altaCuentas, gestorRoles).
		ConBaja(bajaCuentas, bajaRoles).
		ConDominios(dominiosPermitidos())
	if almacenMensajes != nil {
		servidor.ConMensajes(almacenMensajes)
		log.Println("gateway: mensajería del despacho activa")
	}
	if pol, ok := politicaGobernanzaDesdeEnv(); ok {
		servidor.ConGobernanza(pol)
		log.Printf("gateway: gobernanza multifirma activa (umbral %d)", pol.Umbral())
	}
	if auth, ok := oidcDesdeEnv(); ok {
		servidor.ConOIDC(auth, envODefault("OIDC_RUTA_EXITO", "/"))
		log.Println("gateway: login institucional OIDC activo")
	}
	// Endurecimiento: en producción, con OIDC operativo, se deshabilita la
	// identificación clásica (solo-identificador, sin secreto) para cerrar la vía
	// de suplantación. Por defecto queda habilitada (desarrollo y bootstrap).
	if !identificacionClasicaHabilitada() {
		servidor.ConIdentificacionClasica(false)
		log.Println("gateway: identificación clásica DESHABILITADA (solo OIDC)")
	}
	if cierre := conectarNats(servidor); cierre != nil {
		defer cierre()
	}

	srv := &http.Server{
		Addr:              ":" + puerto,
		Handler:           conMetricas(servidor.Rutas()),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("gateway escuchando en :%s", puerto)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("gateway: servidor HTTP: %v", err)
		}
	}()

	// Servidor de métricas en un puerto aparte (solo red interna; Caddy no lo
	// enruta). Prometheus lo raspa en gateway:2112/metrics.
	metricas := servidorMetricas(":2112")
	go func() {
		log.Println("gateway: métricas Prometheus en :2112/metrics")
		if err := metricas.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("gateway: servidor de métricas: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()

	log.Println("gateway: apagando ordenadamente...")
	ctxApagado, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctxApagado); err != nil {
		log.Printf("gateway: error al apagar: %v", err)
	}
	if err := metricas.Shutdown(ctxApagado); err != nil {
		log.Printf("gateway: error al apagar métricas: %v", err)
	}
}

// almacenesDesdeEnv arma los almacenes del Padrón. Con GATEWAY_PADRON_DSN
// configurado usa PostgreSQL (persistente: el provisioning sobrevive a los
// reinicios) y siembra el génesis SOLO si el Padrón está vacío. Sin la
// variable, cae a memoria (solo desarrollo) con el génesis siempre sembrado.
// Si la base está configurada pero no responde, el gateway NO arranca (falla
// cerrado: degradar en silencio a memoria sería una regresión de seguridad).
func almacenesDesdeEnv() (identidad.RepositorioIdentidad, AltaCuentas, BajaCuentas, acceso.AlmacenRoles, BajaRoles, AlmacenExpedientes, GestionExpedientes, AlmacenMensajes, auditoria.Registro, func()) {
	dsn := strings.TrimSpace(os.Getenv("GATEWAY_PADRON_DSN"))
	if dsn == "" {
		p := &padronMemoria{}
		r := &rolesMemoria{}
		e := &expedientesMemoria{}
		sembrarGenesis(p, r, e)
		log.Println("gateway: padrón EN MEMORIA (solo desarrollo): las cuentas se pierden al reiniciar")
		return p, p, p, r, r, e, e, &mensajesMemoria{}, auditoria.NuevoRegistroMemoria(), nil
	}

	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		log.Fatalf("gateway: DSN del padrón inválido: %v", err)
	}
	p := nuevoPadronPG(pool)
	r := nuevoRolesPG(pool)
	e := nuevoExpedientesPG(pool)

	vacio, err := p.Vacio()
	if err != nil {
		log.Fatalf("gateway: el padrón persistente no responde: %v", err)
	}
	if vacio {
		sembrarGenesis(p, r, e)
		log.Println("gateway: padrón persistente vacío; génesis sembrado (admin raíz y cuentas de arranque)")
	} else {
		log.Println("gateway: padrón persistente (PostgreSQL); las cuentas provisionadas se conservan")
	}

	// Mensajería del despacho: exige una clave AES-256 propia para el cifrado
	// en reposo. Sin clave válida, la función queda deshabilitada (explícito).
	var mensajes AlmacenMensajes
	if claveHex := strings.TrimSpace(os.Getenv("GATEWAY_CLAVE_MENSAJES")); claveHex != "" {
		clave, err := hex.DecodeString(claveHex)
		if err != nil || len(clave) != cifrado.TamanoClave {
			log.Println("gateway: GATEWAY_CLAVE_MENSAJES inválida (se esperan 64 hex); mensajería deshabilitada")
		} else if cifrador, err := cifrado.NuevoCifrador(clave); err != nil {
			log.Printf("gateway: cifrador de mensajes: %v; mensajería deshabilitada", err)
		} else if m, err := nuevoMensajesPG(pool, cifrador); err != nil {
			log.Printf("gateway: preparando la mensajería: %v; deshabilitada", err)
		} else {
			mensajes = m
		}
	} else {
		log.Println("gateway: GATEWAY_CLAVE_MENSAJES sin configurar; mensajería deshabilitada")
	}

	// Registro de auditoría consultable persistente (sobrevive a reinicios). Si
	// la tabla no puede prepararse, se cae a memoria (la bitácora autoritativa
	// es ms-auditoria; esta es la vista de conveniencia, no bloquea el arranque).
	var registro auditoria.Registro
	if reg, err := nuevoRegistroPG(pool); err != nil {
		log.Printf("gateway: auditoría persistente no disponible (%v); usando memoria", err)
		registro = auditoria.NuevoRegistroMemoria()
	} else {
		registro = reg
		log.Println("gateway: auditoría consultable PERSISTENTE (sobrevive a reinicios)")
	}
	return p, p, p, r, r, e, e, mensajes, registro, pool.Close
}

// sembrarGenesis siembra el arranque del sistema: el Administrador raíz (ancla
// de confianza) y un conjunto inicial de cuentas con separación de funciones.
// Sobre el Padrón persistente corre UNA sola vez (solo si está vacío); después,
// las altas van por el provisioning del administrador (POST /usuarios), que
// queda auditado.
func sembrarGenesis(alta AltaCuentas, roles acceso.AlmacenRoles, gestion GestionExpedientes) {
	// Cuentas institucionales (dominio @epn.edu.ec, coherente con la allowlist
	// DOMINIOS_PERMITIDOS y con el login del cliente).
	// Génesis: el Administrador raíz. A partir de él se provisiona el resto.
	alta.Registrar("admin@epn.edu.ec")
	roles.AsignarRol("admin@epn.edu.ec", acceso.RolAdministrador)

	// Administradores REALES de génesis (correos institucionales de Entra) para
	// que el login OIDC funcione desde el primer arranque, tomados de
	// GATEWAY_ADMIN_GENESIS (CSV). Sin esta variable, solo queda el admin de demo
	// (que no tiene buzón real y no sirve para OIDC).
	for _, correo := range adminsGenesis() {
		alta.Registrar(correo)
		roles.AsignarRol(correo, acceso.RolAdministrador)
		log.Printf("gateway: administrador de génesis: %s", correo)
	}

	// Secretaría (asigna causas; no juzga).
	alta.Registrar("secretario@epn.edu.ec")
	roles.AsignarRol("secretario@epn.edu.ec", acceso.RolSecretario)

	// Jueces con distinto nivel de habilitación (candidatos del sorteo).
	alta.Registrar("m.andrade@epn.edu.ec")
	roles.AsignarRol("m.andrade@epn.edu.ec", acceso.RolJuez)
	gestion.RegistrarJuez("m.andrade@epn.edu.ec", expedientes.NivelReservado)

	alta.Registrar("j.torres@epn.edu.ec")
	roles.AsignarRol("j.torres@epn.edu.ec", acceso.RolJuez)
	gestion.RegistrarJuez("j.torres@epn.edu.ec", expedientes.NivelSecreto)

	// Auditores (n=3): quórum para la revelación por umbral (SEC-15).
	for _, a := range []string{"auditor.uno@epn.edu.ec", "auditor.dos@epn.edu.ec", "auditor.tres@epn.edu.ec"} {
		alta.Registrar(a)
		roles.AsignarRol(a, acceso.RolAuditor)
	}

	// Causa de ejemplo ya asignada (las nuevas se crean por sorteo vía API). Si
	// ya existe (re-arranque contra un padrón sembrado), se ignora.
	_ = gestion.Crear(expedientes.Expediente{
		ID:     "EXP-042",
		Numero: "2026-00042",
		Tipo:   "penal",
		Delito: "Robo (COIP art. 189)",
		Partes: expedientes.Partes{
			Fiscalia:  "Ab. R. Salazar, Fiscalía Provincial",
			Procesado: "J. P. (cédula reservada)",
			Defensor:  "Defensoría Pública",
			Victima:   "M. C.",
		},
		Acusacion: "La Fiscalía acusa al procesado como autor del delito de robo con fuerza, solicitando pena privativa de libertad conforme al COIP art. 189.",
		Hechos:    "El 14 de junio de 2026, en horas de la noche, el procesado habría sustraído bienes mediante fuerza en el domicilio de la víctima.",
		Pruebas: []string{
			"Parte policial de aprehensión",
			"Reconocimiento del lugar de los hechos",
			"Testimonio de la víctima",
			"Pericia de avalúo de los bienes",
		},
		JuezAsignado:   "m.andrade@epn.edu.ec",
		NivelRequerido: expedientes.NivelReservado,
		Estado:         expedientes.EstadoPendiente,
		CreadoEn:       time.Now(),
	})
}

// conectarNats habilita la emisión de fallos por JetStream si NATS está
// configurado (mTLS). Devuelve la función de cierre, o nil si no se configuró.
func conectarNats(servidor *Servidor) func() {
	url := os.Getenv("NATS_URL")
	if url == "" {
		log.Println("gateway: NATS no configurado; POST /fallos deshabilitado")
		return nil
	}
	tlsCfg, err := mensajeria.CargarConfigTLS(requerirEnv("NATS_CA"), requerirEnv("NATS_CERT"), requerirEnv("NATS_KEY"))
	if err != nil {
		log.Fatalf("gateway: configuración TLS de NATS: %v", err)
	}
	conn, err := mensajeria.Conectar(url, "gateway", tlsCfg)
	if err != nil {
		log.Fatalf("gateway: conectando a NATS: %v", err)
	}
	flujo, err := conn.JetStream()
	if err != nil {
		log.Fatalf("gateway: JetStream: %v", err)
	}
	if err := flujo.AsegurarStream(contracts.StreamFallos, contracts.AsuntoComodin); err != nil {
		log.Fatalf("gateway: asegurando stream: %v", err)
	}
	servidor.ConPublicador(flujo, contracts.AsuntoEntrada)
	log.Println("gateway: conectado a NATS; emisión de fallos habilitada")
	return func() { _ = conn.Cerrar() }
}

// adminsGenesis lee GATEWAY_ADMIN_GENESIS (correos separados por coma) que se
// siembran como administradores en el arranque inicial del Padrón.
func adminsGenesis() []string {
	v := strings.TrimSpace(os.Getenv("GATEWAY_ADMIN_GENESIS"))
	if v == "" {
		return nil
	}
	var correos []string
	for _, c := range strings.Split(v, ",") {
		if t := strings.TrimSpace(c); t != "" {
			correos = append(correos, t)
		}
	}
	return correos
}

// identificacionClasicaHabilitada indica si el endpoint /identificacion (solo
// identificador, sin secreto) sigue activo. Por defecto sí (desarrollo y
// bootstrap); en producción se pone GATEWAY_IDENTIFICACION_CLASICA=false para
// forzar el login OIDC y cerrar la vía de suplantación.
func identificacionClasicaHabilitada() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_IDENTIFICACION_CLASICA")))
	return v != "false" && v != "0" && v != "no"
}

func requerirEnv(clave string) string {
	v := os.Getenv(clave)
	if v == "" {
		log.Fatalf("gateway: falta la variable de entorno %s", clave)
	}
	return v
}

func envODefault(clave, porDefecto string) string {
	if v := os.Getenv(clave); v != "" {
		return v
	}
	return porDefecto
}

// dominiosPermitidos lee la allowlist institucional de DOMINIOS_PERMITIDOS
// (dominios de correo separados por coma, p. ej. "epn.edu.ec"). Vacío = sin
// restricción (desarrollo).
func dominiosPermitidos() []string {
	v := os.Getenv("DOMINIOS_PERMITIDOS")
	if strings.TrimSpace(v) == "" {
		return nil
	}
	var ds []string
	for _, d := range strings.Split(v, ",") {
		if t := strings.TrimSpace(d); t != "" {
			ds = append(ds, t)
		}
	}
	return ds
}

// politicaGobernanzaDesdeEnv construye la política multifirma de SEC-30 desde el
// entorno: GOBERNANZA_APROBADORES (claves públicas Ed25519 en hex, separadas por
// coma) y GOBERNANZA_UMBRAL (entero m). Si no está configurada o es inválida, la
// gobernanza queda deshabilitada (el endpoint responde 503) y se avisa en el log.
func politicaGobernanzaDesdeEnv() (gobernanza.Politica, bool) {
	crudo := strings.TrimSpace(os.Getenv("GOBERNANZA_APROBADORES"))
	if crudo == "" {
		return gobernanza.Politica{}, false
	}
	var claves [][]byte
	for _, h := range strings.Split(crudo, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		clave, err := hex.DecodeString(h)
		if err != nil {
			log.Printf("gateway: GOBERNANZA_APROBADORES con hex inválido; gobernanza deshabilitada")
			return gobernanza.Politica{}, false
		}
		claves = append(claves, clave)
	}
	umbral, err := strconv.Atoi(strings.TrimSpace(envODefault("GOBERNANZA_UMBRAL", "0")))
	if err != nil {
		log.Printf("gateway: GOBERNANZA_UMBRAL inválido; gobernanza deshabilitada")
		return gobernanza.Politica{}, false
	}
	pol, err := gobernanza.NuevaPolitica(claves, umbral)
	if err != nil {
		log.Printf("gateway: política de gobernanza inválida (%v); gobernanza deshabilitada", err)
		return gobernanza.Politica{}, false
	}
	return pol, true
}

// oidcDesdeEnv construye el login institucional OIDC desde el entorno:
// OIDC_TENANT_ID (o OIDC_EMISOR para otro IdP), OIDC_CLIENT_ID,
// OIDC_CLIENT_SECRET y OIDC_REDIRECT_URL. Si falta configuración, el login
// OIDC queda deshabilitado (los endpoints /oauth/* responden 503) y se
// mantiene la identificación clásica. El descubrimiento del proveedor exige
// red al arrancar; si falla, se deshabilita con aviso en el log.
func oidcDesdeEnv() (*oidc.Autenticador, bool) {
	clientID := strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID"))
	if clientID == "" {
		return nil, false
	}
	emisor := strings.TrimSpace(os.Getenv("OIDC_EMISOR"))
	if emisor == "" {
		tenant := strings.TrimSpace(os.Getenv("OIDC_TENANT_ID"))
		if tenant == "" {
			log.Println("gateway: falta OIDC_TENANT_ID u OIDC_EMISOR; login OIDC deshabilitado")
			return nil, false
		}
		emisor = "https://login.microsoftonline.com/" + tenant + "/v2.0"
	}
	secreto := os.Getenv("OIDC_CLIENT_SECRET")
	redirect := strings.TrimSpace(os.Getenv("OIDC_REDIRECT_URL"))
	if secreto == "" || redirect == "" {
		log.Println("gateway: faltan OIDC_CLIENT_SECRET u OIDC_REDIRECT_URL; login OIDC deshabilitado")
		return nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	auth, err := oidc.NuevoAutenticador(ctx, oidc.Config{
		Emisor:       emisor,
		ClientID:     clientID,
		ClientSecret: secreto,
		RedirectURL:  redirect,
	})
	if err != nil {
		log.Printf("gateway: no se pudo descubrir el proveedor OIDC (%v); login OIDC deshabilitado", err)
		return nil, false
	}
	return auth, true
}
