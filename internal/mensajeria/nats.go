package mensajeria

import (
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
)

// Errores que hacen cumplir el mTLS obligatorio del broker (SEC-28).
var (
	// ErrTLSRequerido indica que se intentó conectar sin configuración TLS.
	ErrTLSRequerido = errors.New("mensajeria: la conexión al broker requiere TLS mutuo (SEC-28)")
	// ErrCertClienteRequerido indica que la configuración TLS no presenta un
	// certificado de cliente, sin el cual no existe autenticación mutua.
	ErrCertClienteRequerido = errors.New("mensajeria: la configuración TLS debe incluir el certificado de cliente para mTLS")
)

// Conexion envuelve una conexión a NATS establecida con TLS mutuo.
type Conexion struct {
	nc *nats.Conn
}

// Suscripcion envuelve una suscripción para que los servicios la cancelen sin
// depender directamente del tipo de NATS.
type Suscripcion struct {
	sub *nats.Subscription
}

// Cancelar da de baja la suscripción.
func (s *Suscripcion) Cancelar() error {
	if err := s.sub.Unsubscribe(); err != nil {
		return fmt.Errorf("mensajeria: cancelando suscripción: %w", err)
	}
	return nil
}

// Conectar abre una conexión a NATS forzando TLS mutuo. Rechaza explícitamente
// cualquier intento sin configuración TLS o sin certificado de cliente, de modo
// que no existe ruta de conexión en texto plano (SEC-28). Falla rápido: no
// reintenta ni degrada a una conexión insegura.
func Conectar(url, nombre string, tlsConfig *tls.Config) (*Conexion, error) {
	if tlsConfig == nil {
		return nil, ErrTLSRequerido
	}
	if len(tlsConfig.Certificates) == 0 {
		return nil, ErrCertClienteRequerido
	}

	nc, err := nats.Connect(
		url,
		nats.Name(nombre),
		nats.Secure(tlsConfig),
		nats.RetryOnFailedConnect(false),
		nats.Timeout(5*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("mensajeria: conectando a NATS por mTLS: %w", err)
	}
	return &Conexion{nc: nc}, nil
}

// Publicar envía datos a un asunto y espera la confirmación de envío al broker.
// Los datos viajan cifrados por el túnel mTLS.
func (c *Conexion) Publicar(asunto string, datos []byte) error {
	if err := c.nc.Publish(asunto, datos); err != nil {
		return fmt.Errorf("mensajeria: publicando en %q: %w", asunto, err)
	}
	if err := c.nc.Flush(); err != nil {
		return fmt.Errorf("mensajeria: confirmando envío en %q: %w", asunto, err)
	}
	return nil
}

// Suscribir registra un manejador asíncrono que recibe el contenido de cada
// mensaje publicado en el asunto.
func (c *Conexion) Suscribir(asunto string, manejador func(datos []byte)) (*Suscripcion, error) {
	sub, err := c.nc.Subscribe(asunto, func(m *nats.Msg) {
		manejador(m.Data)
	})
	if err != nil {
		return nil, fmt.Errorf("mensajeria: suscribiendo a %q: %w", asunto, err)
	}
	return &Suscripcion{sub: sub}, nil
}

// Cerrar drena las suscripciones pendientes y cierra la conexión de forma
// ordenada.
func (c *Conexion) Cerrar() error {
	if err := c.nc.Drain(); err != nil {
		return fmt.Errorf("mensajeria: drenando la conexión: %w", err)
	}
	return nil
}
