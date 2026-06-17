// Package mensajeria provee el cliente de NATS con TLS mutuo obligatorio
// (SEC-28): toda conexión al broker se cifra y autentica con certificados de
// cliente, de modo que un fallo en tránsito por la red interna nunca viaja en
// texto plano. Es un adaptador de transporte, deliberadamente desacoplado del
// dominio (regla §7.4); los servicios lo importan sin depender de NATS.
package mensajeria

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// ErrCAInvalida indica que el archivo de CA no contiene certificados PEM válidos.
var ErrCAInvalida = errors.New("mensajeria: el archivo de CA no contiene certificados válidos")

// CargarConfigTLS construye la configuración de TLS mutuo para el cliente:
// confía únicamente en la CA indicada (no en el almacén del sistema) y presenta
// el certificado de cliente para autenticarse ante el broker (mTLS). Exige
// TLS 1.2 como versión mínima.
func CargarConfigTLS(rutaCA, rutaCert, rutaClave string) (*tls.Config, error) {
	// #nosec G304 -- la ruta de la CA proviene de configuración de despliegue
	// confiable (variables de entorno / secretos del pipeline), no de entrada de
	// usuario; es indispensable que sea configurable por entorno.
	caPEM, err := os.ReadFile(rutaCA)
	if err != nil {
		return nil, fmt.Errorf("mensajeria: leyendo CA: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, ErrCAInvalida
	}

	certCliente, err := tls.LoadX509KeyPair(rutaCert, rutaClave)
	if err != nil {
		return nil, fmt.Errorf("mensajeria: cargando certificado de cliente: %w", err)
	}

	return &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{certCliente},
		MinVersion:   tls.VersionTLS12,
	}, nil
}
