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

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/mensajeria"
	"juezseguro/core/internal/suspension"
)

func main() {
	claveHex := requerirEnv("TRIBUNAL_CLAVE_PUBLICA")
	puerto := envODefault("VALIDADOR_PUERTO", "8082")

	claveTribunal, err := hex.DecodeString(claveHex)
	if err != nil {
		log.Fatalf("ms-validador: TRIBUNAL_CLAVE_PUBLICA no es hex válido: %v", err)
	}

	// SEC-07: registro de habilitaciones revocadas (en memoria; en producción, el
	// Padrón). Vacío por defecto: ninguna clave suspendida.
	suspendidos := suspension.NuevoEnMemoria()
	servidor := NuevoServidor(crypto.VerificadorEd25519{}, claveTribunal).ConSuspensiones(suspendidos)
	if cierre := conectarNats(claveTribunal, suspendidos); cierre != nil {
		defer cierre()
	}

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

// conectarNats activa el consumo de fallos.entrada por JetStream si NATS está
// configurado. Cada fallo válido se reenvía a fallos.validados.
func conectarNats(claveTribunal []byte, suspendidos suspension.Registro) func() {
	url := os.Getenv("NATS_URL")
	if url == "" {
		log.Println("ms-validador: NATS no configurado; solo HTTP")
		return nil
	}
	tlsCfg, err := mensajeria.CargarConfigTLS(requerirEnv("NATS_CA"), requerirEnv("NATS_CERT"), requerirEnv("NATS_KEY"))
	if err != nil {
		log.Fatalf("ms-validador: configuración TLS de NATS: %v", err)
	}
	conn, err := mensajeria.Conectar(url, "ms-validador", tlsCfg)
	if err != nil {
		log.Fatalf("ms-validador: conectando a NATS: %v", err)
	}
	flujo, err := conn.JetStream()
	if err != nil {
		log.Fatalf("ms-validador: JetStream: %v", err)
	}
	if err := flujo.AsegurarStream(contracts.StreamFallos, contracts.AsuntoComodin); err != nil {
		log.Fatalf("ms-validador: asegurando stream: %v", err)
	}
	verificador := crypto.VerificadorEd25519{}
	if _, err := flujo.Consumir(contracts.AsuntoEntrada, contracts.DurableValidador, func(datos []byte) error {
		return procesarFalloEntrante(datos, verificador, claveTribunal, suspendidos, func(validado []byte) error {
			return flujo.Publicar(contracts.AsuntoValidados, validado)
		})
	}); err != nil {
		log.Fatalf("ms-validador: registrando consumidor: %v", err)
	}
	log.Println("ms-validador: consumiendo fallos.entrada")
	return func() { _ = conn.Cerrar() }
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
