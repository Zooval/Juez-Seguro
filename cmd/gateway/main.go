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
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/sesion"
)

func main() {
	clave := requerirEnv("GATEWAY_CLAVE_HMAC")
	puerto := envODefault("GATEWAY_PUERTO", "8080")

	padron := &padronMemoria{}
	nonces := &noncesMemoria{}
	roles := &rolesMemoria{}
	sink := sinkLog{}
	sembrarDesarrollo(padron, roles)

	identificador := identidad.NuevoServicio(padron)
	autenticador := sesion.NuevoAutenticador([]byte(clave), nonces, sink)
	control := acceso.NuevoControlIntentos(time.Now, sink)

	servidor := NuevoServidor(identificador, autenticador, control, roles)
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
func sembrarDesarrollo(p *padronMemoria, r *rolesMemoria) {
	p.registrar("juez.azul@tribunal")
	p.registrar("admin@tribunal")
	r.AsignarRol("juez.azul@tribunal", acceso.RolJuez)
	r.AsignarRol("admin@tribunal", acceso.RolAdministrador)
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
