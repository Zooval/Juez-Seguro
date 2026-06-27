package auditoria

import (
	"testing"
	"time"
)

func ev(tipo, sujeto, estado string, t time.Time) Evento {
	return Evento{Marca: t, Tipo: tipo, Sujeto: sujeto, EstadoValidacion: estado}
}

func TestCoincidePorFechaTipoYEstado(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	e := ev("fallo_emitido", "juez.azul@tribunal", "validado", base)

	casos := []struct {
		nombre   string
		filtro   Filtro
		esperado bool
	}{
		{"filtro vacío pasa todo", Filtro{}, true},
		{"dentro del rango", Filtro{Desde: base.Add(-time.Hour), Hasta: base.Add(time.Hour)}, true},
		{"antes del rango", Filtro{Desde: base.Add(time.Hour)}, false},
		{"después del rango", Filtro{Hasta: base.Add(-time.Hour)}, false},
		{"tipo coincide", Filtro{Tipo: "fallo_emitido"}, true},
		{"tipo no coincide", Filtro{Tipo: "sesion_iniciada"}, false},
		{"estado coincide", Filtro{EstadoValidacion: "validado"}, true},
		{"estado no coincide", Filtro{EstadoValidacion: "rechazado"}, false},
		{"combinación coincide", Filtro{Tipo: "fallo_emitido", EstadoValidacion: "validado"}, true},
		{"combinación falla por estado", Filtro{Tipo: "fallo_emitido", EstadoValidacion: "rechazado"}, false},
	}
	for _, c := range casos {
		if got := Coincide(e, c.filtro); got != c.esperado {
			t.Errorf("%s: Coincide=%v, esperado %v", c.nombre, got, c.esperado)
		}
	}
}

func TestConsultarFiltraYOrdenaDescendente(t *testing.T) {
	r := NuevoRegistroMemoria()
	t0 := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	r.Registrar(ev("sesion_iniciada", "juez.azul@tribunal", "", t0))
	r.Registrar(ev("fallo_emitido", "juez.azul@tribunal", "validado", t0.Add(time.Hour)))
	r.Registrar(ev("fallo_emitido", "juez.rojo@tribunal", "rechazado", t0.Add(2*time.Hour)))

	// Sin filtro: 3 eventos, del más reciente al más antiguo.
	todos := r.Consultar(Filtro{})
	if len(todos) != 3 {
		t.Fatalf("se esperaban 3 eventos, fueron %d", len(todos))
	}
	if !todos[0].Marca.After(todos[1].Marca) || !todos[1].Marca.After(todos[2].Marca) {
		t.Error("los eventos deben venir en orden descendente por fecha")
	}

	// Filtro por tipo + estado.
	rechazados := r.Consultar(Filtro{Tipo: "fallo_emitido", EstadoValidacion: "rechazado"})
	if len(rechazados) != 1 || rechazados[0].Sujeto != "juez.rojo@tribunal" {
		t.Fatalf("filtro tipo+estado incorrecto: %+v", rechazados)
	}

	// Filtro por rango de fechas (solo la última hora).
	recientes := r.Consultar(Filtro{Desde: t0.Add(90 * time.Minute)})
	if len(recientes) != 1 || recientes[0].EstadoValidacion != "rechazado" {
		t.Fatalf("filtro por fecha incorrecto: %+v", recientes)
	}
}

func TestConsultarSinCoincidenciasDevuelveVacioNoNil(t *testing.T) {
	r := NuevoRegistroMemoria()
	res := r.Consultar(Filtro{Tipo: "inexistente"})
	if res == nil {
		t.Fatal("Consultar nunca debe devolver nil")
	}
	if len(res) != 0 {
		t.Fatalf("se esperaba vacío, fueron %d", len(res))
	}
}
