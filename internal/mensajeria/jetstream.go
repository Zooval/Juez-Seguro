package mensajeria

import (
	"fmt"

	"github.com/nats-io/nats.go"
)

// Flujo envuelve un contexto JetStream para publicación y consumo persistentes:
// los mensajes sobreviven reinicios y se redentregan si el consumidor falla, lo
// que evita perder un fallo en tránsito.
type Flujo struct {
	js nats.JetStreamContext
}

// JetStream obtiene el contexto JetStream sobre la conexión mTLS existente.
func (c *Conexion) JetStream() (*Flujo, error) {
	js, err := c.nc.JetStream()
	if err != nil {
		return nil, fmt.Errorf("mensajeria: obteniendo JetStream: %w", err)
	}
	return &Flujo{js: js}, nil
}

// AsegurarStream crea el stream con almacenamiento en disco si no existe (es
// idempotente: si ya existe, no hace nada).
func (f *Flujo) AsegurarStream(nombre string, asuntos ...string) error {
	if _, err := f.js.StreamInfo(nombre); err == nil {
		return nil
	}
	if _, err := f.js.AddStream(&nats.StreamConfig{
		Name:     nombre,
		Subjects: asuntos,
		Storage:  nats.FileStorage,
	}); err != nil {
		return fmt.Errorf("mensajeria: creando stream %q: %w", nombre, err)
	}
	return nil
}

// Publicar publica de forma persistente en un asunto del stream y espera la
// confirmación del servidor.
func (f *Flujo) Publicar(asunto string, datos []byte) error {
	if _, err := f.js.Publish(asunto, datos); err != nil {
		return fmt.Errorf("mensajeria: publicando en %q: %w", asunto, err)
	}
	return nil
}

// Consumir registra un consumidor durable que procesa cada mensaje y lo confirma
// (ack) solo si el manejador no devuelve error; si devuelve error, lo marca para
// redentrega (nak). El nombre durable permite retomar donde se quedó tras un
// reinicio.
func (f *Flujo) Consumir(asunto, durable string, manejador func(datos []byte) error) (*Suscripcion, error) {
	sub, err := f.js.Subscribe(asunto, func(m *nats.Msg) {
		if err := manejador(m.Data); err != nil {
			_ = m.Nak()
			return
		}
		_ = m.Ack()
	}, nats.Durable(durable), nats.ManualAck())
	if err != nil {
		return nil, fmt.Errorf("mensajeria: consumiendo %q: %w", asunto, err)
	}
	return &Suscripcion{sub: sub}, nil
}
