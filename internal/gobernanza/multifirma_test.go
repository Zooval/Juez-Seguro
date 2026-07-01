package gobernanza

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

type aprobador struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func nuevoAprobador(t *testing.T) aprobador {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}
	return aprobador{pub: pub, priv: priv}
}

func (a aprobador) aprobar(sol SolicitudCambioCritico) Aprobacion {
	return Aprobacion{ClavePublica: a.pub, Firma: ed25519.Sign(a.priv, sol.BytesCanonicos())}
}

func solicitudDemo() SolicitudCambioCritico {
	return SolicitudCambioCritico{
		Operacion: DesactivarInmutabilidad,
		Nonce:     "018f9b3e-0000-7000-8000-000000000001",
		Motivo:    "migración autorizada del ledger",
	}
}

func TestAutorizarConQuorumSuficiente(t *testing.T) {
	a, b, c := nuevoAprobador(t), nuevoAprobador(t), nuevoAprobador(t)
	pol, err := NuevaPolitica([][]byte{a.pub, b.pub, c.pub}, 2)
	if err != nil {
		t.Fatalf("política: %v", err)
	}
	sol := solicitudDemo()
	if err := pol.Autorizar(sol, []Aprobacion{a.aprobar(sol), b.aprobar(sol)}); err != nil {
		t.Fatalf("2 de 3 debería autorizar: %v", err)
	}
}

func TestBloqueaPorDebajoDelUmbral(t *testing.T) {
	a, b := nuevoAprobador(t), nuevoAprobador(t)
	pol, _ := NuevaPolitica([][]byte{a.pub, b.pub}, 2)
	sol := solicitudDemo()
	// Una sola aprobación: el administrador NO puede desactivar por sí solo.
	if err := pol.Autorizar(sol, []Aprobacion{a.aprobar(sol)}); !errors.Is(err, ErrUmbralNoAlcanzado) {
		t.Fatalf("1 de 2 debía bloquearse; err=%v", err)
	}
	if err := pol.Autorizar(sol, nil); !errors.Is(err, ErrUmbralNoAlcanzado) {
		t.Fatalf("sin aprobaciones debía bloquearse; err=%v", err)
	}
}

func TestRechazaAprobadorNoAutorizado(t *testing.T) {
	a, b := nuevoAprobador(t), nuevoAprobador(t)
	intruso := nuevoAprobador(t)
	pol, _ := NuevaPolitica([][]byte{a.pub, b.pub}, 2)
	sol := solicitudDemo()
	if err := pol.Autorizar(sol, []Aprobacion{a.aprobar(sol), intruso.aprobar(sol)}); !errors.Is(err, ErrAprobadorNoAutorizado) {
		t.Fatalf("un intruso debía rechazarse; err=%v", err)
	}
}

func TestRechazaAprobacionDuplicada(t *testing.T) {
	a, b := nuevoAprobador(t), nuevoAprobador(t)
	pol, _ := NuevaPolitica([][]byte{a.pub, b.pub}, 2)
	sol := solicitudDemo()
	// Un mismo aprobador no puede contar dos veces para fingir quórum.
	if err := pol.Autorizar(sol, []Aprobacion{a.aprobar(sol), a.aprobar(sol)}); !errors.Is(err, ErrAprobacionDuplicada) {
		t.Fatalf("aprobación duplicada debía rechazarse; err=%v", err)
	}
}

func TestRechazaFirmaInvalida(t *testing.T) {
	a, b := nuevoAprobador(t), nuevoAprobador(t)
	pol, _ := NuevaPolitica([][]byte{a.pub, b.pub}, 2)
	sol := solicitudDemo()

	// Firma de a sobre OTRA solicitud (nonce distinto): no vale para ésta.
	otra := sol
	otra.Nonce = "018f9b3e-0000-7000-8000-000000000002"
	falsa := Aprobacion{ClavePublica: a.pub, Firma: a.aprobar(otra).Firma}
	if err := pol.Autorizar(sol, []Aprobacion{falsa, b.aprobar(sol)}); !errors.Is(err, ErrFirmaInvalida) {
		t.Fatalf("firma sobre otra solicitud debía rechazarse; err=%v", err)
	}
}

func TestRechazaOperacionDesconocida(t *testing.T) {
	a, b := nuevoAprobador(t), nuevoAprobador(t)
	pol, _ := NuevaPolitica([][]byte{a.pub, b.pub}, 2)
	sol := solicitudDemo()
	sol.Operacion = "formatear_todo"
	if err := pol.Autorizar(sol, []Aprobacion{a.aprobar(sol), b.aprobar(sol)}); !errors.Is(err, ErrOperacionDesconocida) {
		t.Fatalf("operación desconocida debía rechazarse; err=%v", err)
	}
}

func TestNuevaPoliticaValida(t *testing.T) {
	a := nuevoAprobador(t)
	if _, err := NuevaPolitica([][]byte{a.pub}, 0); !errors.Is(err, ErrPoliticaInvalida) {
		t.Fatal("umbral 0 debía ser inválido")
	}
	if _, err := NuevaPolitica([][]byte{a.pub}, 2); !errors.Is(err, ErrPoliticaInvalida) {
		t.Fatal("umbral mayor que aprobadores debía ser inválido")
	}
	if _, err := NuevaPolitica([][]byte{{0x01, 0x02}}, 1); !errors.Is(err, ErrPoliticaInvalida) {
		t.Fatal("clave de tamaño inválido debía rechazarse")
	}
}
