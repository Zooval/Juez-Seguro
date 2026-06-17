package mensajeria

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// escribirCertAutofirmado genera un certificado autofirmado (que sirve a la vez
// de CA y de certificado de cliente) y lo escribe en archivos temporales. Permite
// probar CargarConfigTLS de forma hermética, sin depender de los certs de
// desarrollo ni de la red.
func escribirCertAutofirmado(t *testing.T) (rutaCA, rutaCert, rutaClave string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}

	plantilla := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mtls"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &plantilla, &plantilla, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("creando certificado: %v", err)
	}

	dir := t.TempDir()
	rutaCert = filepath.Join(dir, "cert.pem")
	rutaClave = filepath.Join(dir, "key.pem")
	escribirPEM(t, rutaCert, "CERTIFICATE", der)

	claveDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("serializando clave: %v", err)
	}
	escribirPEM(t, rutaClave, "PRIVATE KEY", claveDER)

	// El certificado autofirmado actúa como su propia CA.
	return rutaCert, rutaCert, rutaClave
}

func escribirPEM(t *testing.T, ruta, tipo string, der []byte) {
	t.Helper()
	f, err := os.Create(ruta)
	if err != nil {
		t.Fatalf("creando %s: %v", ruta, err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: tipo, Bytes: der}); err != nil {
		t.Fatalf("escribiendo PEM: %v", err)
	}
}

func TestCargarConfigTLSValida(t *testing.T) {
	ca, cert, clave := escribirCertAutofirmado(t)

	cfg, err := CargarConfigTLS(ca, cert, clave)
	if err != nil {
		t.Fatalf("no debería fallar: %v", err)
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs no debería ser nil (debe confiar solo en la CA indicada)")
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("se esperaba 1 certificado de cliente, hay %d", len(cfg.Certificates))
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatal("MinVersion debería ser TLS 1.2")
	}
}

func TestCargarConfigTLSCAInexistente(t *testing.T) {
	_, cert, clave := escribirCertAutofirmado(t)
	if _, err := CargarConfigTLS(filepath.Join(t.TempDir(), "no-existe.pem"), cert, clave); err == nil {
		t.Fatal("se esperaba error por archivo de CA inexistente")
	}
}

func TestCargarConfigTLSCAInvalida(t *testing.T) {
	dir := t.TempDir()
	caMala := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caMala, []byte("esto no es un PEM válido"), 0o600); err != nil {
		t.Fatalf("preparando CA inválida: %v", err)
	}
	_, cert, clave := escribirCertAutofirmado(t)

	if _, err := CargarConfigTLS(caMala, cert, clave); !errors.Is(err, ErrCAInvalida) {
		t.Fatalf("se esperaba ErrCAInvalida, se obtuvo %v", err)
	}
}
