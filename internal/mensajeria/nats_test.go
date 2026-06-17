package mensajeria

import (
	"crypto/tls"
	"errors"
	"testing"
)

// Estas pruebas verifican que la imposición de mTLS (SEC-28) ocurre antes de
// cualquier intento de conexión: no requieren un broker en ejecución.

func TestConectarRechazaSinTLS(t *testing.T) {
	if _, err := Conectar("tls://localhost:4222", "x", nil); !errors.Is(err, ErrTLSRequerido) {
		t.Fatalf("se esperaba ErrTLSRequerido, se obtuvo %v", err)
	}
}

func TestConectarRechazaSinCertificadoCliente(t *testing.T) {
	// Configuración TLS sin certificado de cliente: no hay autenticación mutua.
	if _, err := Conectar("tls://localhost:4222", "x", &tls.Config{MinVersion: tls.VersionTLS12}); !errors.Is(err, ErrCertClienteRequerido) {
		t.Fatalf("se esperaba ErrCertClienteRequerido, se obtuvo %v", err)
	}
}
