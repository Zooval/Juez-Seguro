// Comando ms-validador: el motor de validación judicial. Verifica integridad
// (SEC-17) y firma de grupo del tribunal (SEC-10/16) antes de que un fallo se
// persista. Es stateless: no toca base de datos. La clave pública del tribunal
// proviene de variable de entorno (en el futuro, de la ceremonia DKG / SEC-15).
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	"juezseguro/core/internal/crypto"
)

func main() {
	claveHex := requerirEnv("TRIBUNAL_CLAVE_PUBLICA")
	puerto := envODefault("VALIDADOR_PUERTO", "8082")

	claveTribunal, err := hex.DecodeString(claveHex)
	if err != nil {
		log.Fatalf("ms-validador: TRIBUNAL_CLAVE_PUBLICA no es hex válido: %v", err)
	}

	servidor := NuevoServidor(crypto.VerificadorEd25519{}, claveTribunal)
	srv := &http.Server{
		Addr:              ":" + puerto,
		Handler:           servidor.Rutas(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("ms-validador escuchando en :%s", puerto)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("ms-validador: servidor HTTP: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()

	log.Println("ms-validador: apagando ordenadamente...")
	ctxApagado, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctxApagado); err != nil {
		log.Printf("ms-validador: error al apagar: %v", err)
	}
}

func requerirEnv(clave string) string {
	v := os.Getenv(clave)
	if v == "" {
		log.Fatalf("ms-validador: falta la variable de entorno %s", clave)
	}
	return v
}

func envODefault(clave, porDefecto string) string {
	if v := os.Getenv(clave); v != "" {
		return v
	}
	return porDefecto
}
