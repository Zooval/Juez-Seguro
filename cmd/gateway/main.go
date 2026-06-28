// Comando gateway: la frontera del sistema. Une identificación (SEC-02),
// credenciales de sesión (SEC-04), bloqueo por intentos (SEC-05) y control de
// acceso por rol (SEC-01). La clave HMAC de sesión proviene de variable de
// entorno (nunca incrustada). Los almacenes son en memoria para desarrollo; en
// producción se reemplazan por el Padrón, el KV de NATS y la auditoría.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/mensajeria"
	"juezseguro/core/internal/sesion"
)

func main() {
	clave := requerirEnv("GATEWAY_CLAVE_HMAC")
	puerto := envODefault("GATEWAY_PUERTO", "8080")

	padron := &padronMemoria{}
	nonces := &noncesMemoria{}
	roles := &rolesMemoria{}
	// Registro de auditoría consultable (SEC-20): los eventos de sesión y los
	// bloqueos se vuelcan aquí (además del log) para que el auditor los consulte.
	registro := auditoria.NuevoRegistroMemoria()
	sink := sinkAuditoria{registro: registro}
	expedientesStore := &expedientesMemoria{}
	sembrarDesarrollo(padron, roles, expedientesStore)

	identificador := identidad.NuevoServicio(padron)
	autenticador := sesion.NuevoAutenticador([]byte(clave), nonces, sink)
	control := acceso.NuevoControlIntentos(time.Now, sink)

	servidor := NuevoServidor(identificador, autenticador, control, roles).
		ConAuditoria(registro).
		ConExpedientes(expedientesStore)
	if cierre := conectarNats(servidor); cierre != nil {
		defer cierre()
	}

	srv := &http.Server{
		Addr:              ":" + puerto,
		Handler:           servidor.Rutas(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("gateway escuchando en :%s", puerto)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("gateway: servidor HTTP: %v", err)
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
}

// sembrarDesarrollo registra identidades y roles de ejemplo para poder probar el
// gateway localmente. En producción esto viene del Padrón/almacén real.
func sembrarDesarrollo(p *padronMemoria, r *rolesMemoria, e *expedientesMemoria) {
	p.registrar("juez.azul@tribunal")
	p.registrar("admin@tribunal")
	p.registrar("auditor@tribunal")
	r.AsignarRol("juez.azul@tribunal", acceso.RolJuez)
	r.AsignarRol("admin@tribunal", acceso.RolAdministrador)
	r.AsignarRol("auditor@tribunal", acceso.RolAuditor)

	// SEC-06: un expediente reservado asignado a la jueza azul, con su nivel.
	e.registrarExpediente(expedientes.Expediente{
		ID:             "EXP-042",
		JuezAsignado:   "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado,
	})
	e.asignarNivel("juez.azul@tribunal", expedientes.NivelReservado)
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
