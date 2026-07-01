// Comando ms-auditoria: el servicio de Registro de Auditoría Aislado (SEC-18 /
// RF-18). Consume los fallos ya validados de NATS JetStream y, por cada uno,
// agrega un evento append-only en la base de AUDITORÍA —una instancia PostgreSQL
// físicamente separada de la de fallos (subred, certificados y credenciales
// propias; regla §2)— que contiene fecha y hora, hash del documento y resultado
// de la validación, junto a una referencia PSEUDÓNIMA del emisor; nunca su
// identidad real. Se conecta con el rol de aplicación de mínimo privilegio y
// mTLS; ningún secreto se incrusta en el binario (todo por variables de entorno).
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/mensajeria"
	"juezseguro/core/internal/persistencia"
)

func main() {
	dsn := requerirEnv("MS_AUDITORIA_DSN")
	puerto := envODefault("MS_AUDITORIA_PUERTO", "8083")

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		log.Fatalf("ms-auditoria: DSN inválido: %v", err)
	}
	// SEC-21: si la base emite una alerta (RAISE WARNING del trigger de
	// inmutabilidad ante un intento de UPDATE/DELETE/TRUNCATE), se registra de
	// inmediato en el log del servicio. La alerta primaria vive en el log del
	// servidor PostgreSQL; esto la surface también aquí cuando llega por la
	// conexión del microservicio.
	config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, aviso *pgconn.Notice) {
		if aviso.Severity == "WARNING" {
			log.Printf("ms-auditoria: ALERTA de la base de auditoría: %s", aviso.Message)
		}
	}

	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		log.Fatalf("ms-auditoria: conectando a PostgreSQL: %v", err)
	}
	defer pool.Close()

	repo := persistencia.NuevoRepositorioAuditoriaPostgres(pool)
	servidor := NuevoServidor(repo)
	if cierre := conectarNats(repo); cierre != nil {
		defer cierre()
	}

	srv := &http.Server{
		Addr:              ":" + puerto,
		Handler:           servidor.Rutas(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("ms-auditoria escuchando en :%s", puerto)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("ms-auditoria: servidor HTTP: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()

	log.Println("ms-auditoria: apagando ordenadamente...")
	ctxApagado, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctxApagado); err != nil {
		log.Printf("ms-auditoria: error al apagar: %v", err)
	}
}

// conectarNats activa el consumo de fallos.validados por JetStream si NATS está
// configurado. Cada fallo validado genera su evento de auditoría aislado.
func conectarNats(repo persistencia.RepositorioAuditoria) func() {
	url := os.Getenv("NATS_URL")
	if url == "" {
		log.Println("ms-auditoria: NATS no configurado; solo HTTP")
		return nil
	}
	tlsCfg, err := mensajeria.CargarConfigTLS(requerirEnv("NATS_CA"), requerirEnv("NATS_CERT"), requerirEnv("NATS_KEY"))
	if err != nil {
		log.Fatalf("ms-auditoria: configuración TLS de NATS: %v", err)
	}
	conn, err := mensajeria.Conectar(url, "ms-auditoria", tlsCfg)
	if err != nil {
		log.Fatalf("ms-auditoria: conectando a NATS: %v", err)
	}
	flujo, err := conn.JetStream()
	if err != nil {
		log.Fatalf("ms-auditoria: JetStream: %v", err)
	}
	if err := flujo.AsegurarStream(contracts.StreamFallos, contracts.AsuntoComodin); err != nil {
		log.Fatalf("ms-auditoria: asegurando stream: %v", err)
	}
	if _, err := flujo.Consumir(contracts.AsuntoValidados, contracts.DurableAuditoria, func(datos []byte) error {
		return procesarFalloValidado(context.Background(), datos, repo)
	}); err != nil {
		log.Fatalf("ms-auditoria: registrando consumidor: %v", err)
	}
	log.Println("ms-auditoria: consumiendo fallos.validados")
	return func() { _ = conn.Cerrar() }
}

func requerirEnv(clave string) string {
	v := os.Getenv(clave)
	if v == "" {
		log.Fatalf("ms-auditoria: falta la variable de entorno %s", clave)
	}
	return v
}

func envODefault(clave, porDefecto string) string {
	if v := os.Getenv(clave); v != "" {
		return v
	}
	return porDefecto
}
