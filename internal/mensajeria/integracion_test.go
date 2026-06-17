//go:build integration

// Prueba de integración de SEC-28: requiere el stack de docker-compose en
// ejecución (NATS con mTLS) y los certificados de desarrollo generados en
// infra-ops/certs. No corre en el CI estándar; se ejecuta con:
//
//	go test -tags integration ./internal/mensajeria/
package mensajeria

import (
	"testing"
	"time"
)

func TestRoundTripMTLS(t *testing.T) {
	cfg, err := CargarConfigTLS(
		"../../infra-ops/certs/ca.crt",
		"../../infra-ops/certs/client/client.crt",
		"../../infra-ops/certs/client/client.key",
	)
	if err != nil {
		t.Fatalf("cargando configuración TLS: %v", err)
	}

	conn, err := Conectar("tls://localhost:4222", "test-sec28", cfg)
	if err != nil {
		t.Fatalf("conectando a NATS por mTLS: %v", err)
	}
	defer func() {
		if err := conn.Cerrar(); err != nil {
			t.Errorf("cerrando conexión: %v", err)
		}
	}()

	recibido := make(chan []byte, 1)
	sub, err := conn.Suscribir("test.sec28", func(datos []byte) {
		recibido <- datos
	})
	if err != nil {
		t.Fatalf("suscribiendo: %v", err)
	}
	defer func() { _ = sub.Cancelar() }()

	if err := conn.Publicar("test.sec28", []byte("hola mTLS")); err != nil {
		t.Fatalf("publicando: %v", err)
	}

	select {
	case msg := <-recibido:
		if string(msg) != "hola mTLS" {
			t.Fatalf("mensaje inesperado por el túnel mTLS: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no se recibió el mensaje a través del túnel mTLS")
	}
}
