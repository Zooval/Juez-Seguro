// Comando ms-persistencia: el "Ledger Service" (RF-24). Expone por HTTP la
// persistencia anónima y encadenada de fallos (SEC-12/24/25/23), verificando la
// firma de grupo antes de almacenar. Se conecta a PostgreSQL con el rol de
// aplicación de mínimo privilegio y mTLS; ninguna credencial ni clave se incrusta
// en el binario (todo por variables de entorno).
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

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/persistencia"
)

func main() {
	dsn := requerirEnv("MS_PERSISTENCIA_DSN")
	claveHex := requerirEnv("TRIBUNAL_CLAVE_PUBLICA")
	puerto := envODefault("MS_PERSISTENCIA_PUERTO", "8081")

	claveTribunal, err := hex.DecodeString(claveHex)
	if err != nil {
		log.Fatalf("ms-persistencia: TRIBUNAL_CLAVE_PUBLICA no es hex válido: %v", err)
	}

	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		log.Fatalf("ms-persistencia: conectando a PostgreSQL: %v", err)
	}
	defer pool.Close()

	repo := persistencia.NuevoRepositorioPostgres(pool)
	servidor := NuevoServidor(repo, crypto.VerificadorEd25519{}, claveTribunal)

	srv := &http.Server{
		Addr:              ":" + puerto,
		Handler:           servidor.Rutas(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("ms-persistencia escuchando en :%s", puerto)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("ms-persistencia: servidor HTTP: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()

	log.Println("ms-persistencia: apagando ordenadamente...")
	ctxApagado, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctxApagado); err != nil {
		log.Printf("ms-persistencia: error al apagar: %v", err)
	}
}

func requerirEnv(clave string) string {
	v := os.Getenv(clave)
	if v == "" {
		log.Fatalf("ms-persistencia: falta la variable de entorno %s", clave)
	}
	return v
}

func envODefault(clave, porDefecto string) string {
	if v := os.Getenv(clave); v != "" {
		return v
	}
	return porDefecto
}
