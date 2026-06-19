package acceso

import (
	"testing"
	"time"
)

type alertasFalso struct {
	eventos []string
}

func (a *alertasFalso) Alertar(evento, _ string) {
	a.eventos = append(a.eventos, evento)
}

func TestBloqueaTrasCincoFallosConsecutivos(t *testing.T) {
	ahora := time.Now()
	alertas := &alertasFalso{}
	c := NuevoControlIntentos(func() time.Time { return ahora }, alertas)

	for i := 0; i < MaxIntentosFallidos-1; i++ {
		if c.RegistrarFallo("juez.azul") {
			t.Fatalf("no debería bloquear en el intento %d", i+1)
		}
	}
	if c.EstaBloqueado("juez.azul") {
		t.Fatal("no debería estar bloqueado antes del 5º fallo")
	}

	if !c.RegistrarFallo("juez.azul") {
		t.Fatal("el 5º fallo consecutivo debería bloquear la cuenta")
	}
	if !c.EstaBloqueado("juez.azul") {
		t.Fatal("la cuenta debería quedar bloqueada")
	}
	if len(alertas.eventos) != 1 || alertas.eventos[0] != EventoCuentaBloqueada {
		t.Fatalf("debió emitirse una alerta de seguridad, hubo %v", alertas.eventos)
	}
}

func TestExitoReiniciaElContador(t *testing.T) {
	ahora := time.Now()
	c := NuevoControlIntentos(func() time.Time { return ahora }, &alertasFalso{})

	for i := 0; i < 4; i++ {
		c.RegistrarFallo("juez.azul")
	}
	c.RegistrarExito("juez.azul")

	for i := 0; i < 4; i++ {
		if c.RegistrarFallo("juez.azul") {
			t.Fatal("tras un éxito, 4 fallos no deberían bloquear")
		}
	}
}

func TestBloqueoEsTemporal(t *testing.T) {
	ahora := time.Now()
	c := NuevoControlIntentos(func() time.Time { return ahora }, &alertasFalso{})

	for i := 0; i < MaxIntentosFallidos; i++ {
		c.RegistrarFallo("juez.azul")
	}
	if !c.EstaBloqueado("juez.azul") {
		t.Fatal("debería estar bloqueado tras 5 fallos")
	}

	// Avanza el reloj más allá de la duración del bloqueo.
	ahora = ahora.Add(DuracionBloqueo + time.Second)
	if c.EstaBloqueado("juez.azul") {
		t.Fatal("el bloqueo debería expirar tras DuracionBloqueo")
	}
}

func TestBloqueoAisladoPorCuenta(t *testing.T) {
	ahora := time.Now()
	c := NuevoControlIntentos(func() time.Time { return ahora }, &alertasFalso{})

	for i := 0; i < MaxIntentosFallidos; i++ {
		c.RegistrarFallo("juez.azul")
	}
	if c.EstaBloqueado("juez.rojo") {
		t.Fatal("el bloqueo de una cuenta no debe afectar a otra")
	}
}
