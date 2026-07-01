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

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/mensajeria"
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
	if cierre := conectarNats(repo); cierre != nil {
		defer cierre()
	}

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

	// SEC-22: verificación periódica de integridad. El intervalo es configurable
	// (por defecto 1h); "0" o un valor inválido la deshabilitan.
	arrancarVerificacionIntegridad(ctx, repo, intervaloIntegridad())

	<-ctx.Done()

	log.Println("ms-persistencia: apagando ordenadamente...")
	ctxApagado, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctxApagado); err != nil {
		log.Printf("ms-persistencia: error al apagar: %v", err)
	}
}

// conectarNats activa el consumo de fallos.validados por JetStream si NATS está
// configurado. Cada fallo validado se persiste en el ledger.
func conectarNats(repo persistencia.RepositorioFallos) func() {
	url := os.Getenv("NATS_URL")
	if url == "" {
		log.Println("ms-persistencia: NATS no configurado; solo HTTP")
		return nil
	}
	tlsCfg, err := mensajeria.CargarConfigTLS(requerirEnv("NATS_CA"), requerirEnv("NATS_CERT"), requerirEnv("NATS_KEY"))
	if err != nil {
		log.Fatalf("ms-persistencia: configuración TLS de NATS: %v", err)
	}
	conn, err := mensajeria.Conectar(url, "ms-persistencia", tlsCfg)
	if err != nil {
		log.Fatalf("ms-persistencia: conectando a NATS: %v", err)
	}
	flujo, err := conn.JetStream()
	if err != nil {
		log.Fatalf("ms-persistencia: JetStream: %v", err)
	}
	if err := flujo.AsegurarStream(contracts.StreamFallos, contracts.AsuntoComodin); err != nil {
		log.Fatalf("ms-persistencia: asegurando stream: %v", err)
	}
	if _, err := flujo.Consumir(contracts.AsuntoValidados, contracts.DurablePersistencia, func(datos []byte) error {
		return procesarFalloValidado(context.Background(), datos, repo)
	}); err != nil {
		log.Fatalf("ms-persistencia: registrando consumidor: %v", err)
	}
	log.Println("ms-persistencia: consumiendo fallos.validados")
	return func() { _ = conn.Cerrar() }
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

// intervaloIntegridad devuelve el periodo de la verificación de integridad
// (SEC-22) desde MS_PERSISTENCIA_INTEGRIDAD_INTERVALO (formato time.Duration, p.
// ej. "30m", "1h"). Por defecto 1h; un valor inválido o "0" la deshabilita.
func intervaloIntegridad() time.Duration {
	crudo := envODefault("MS_PERSISTENCIA_INTEGRIDAD_INTERVALO", "1h")
	d, err := time.ParseDuration(crudo)
	if err != nil {
		log.Printf("ms-persistencia: MS_PERSISTENCIA_INTEGRIDAD_INTERVALO inválido (%q); verificación deshabilitada", crudo)
		return 0
	}
	return d
}
