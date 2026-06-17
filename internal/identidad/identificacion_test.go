package identidad

import "testing"

// repoFalso es un Padrón de prueba en memoria.
type repoFalso struct {
	registrados map[string]bool
}

func (r repoFalso) EstaRegistrado(identificador string) bool {
	return r.registrados[identificador]
}

func servicioConRegistrados(ids ...string) *Servicio {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return NuevoServicio(repoFalso{registrados: m})
}

func TestIdentificar(t *testing.T) {
	s := servicioConRegistrados("juez.azul@tribunal", "juez.rojo@tribunal")

	casos := []struct {
		nombre        string
		identificador string
		esperar       ResultadoIdentificacion
	}{
		{"sin identificador redirige", "", RequiereIdentificacion},
		{"identificador registrado", "juez.azul@tribunal", Identificado},
		{"identificador no registrado", "juez.verde@tribunal", Denegado},
		{"identificador malformado", "juez azul!$", Denegado},
		{"identificador demasiado largo", string(make([]byte, longitudMaxIdentificador+1)), Denegado},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := s.Identificar(c.identificador); got != c.esperar {
				t.Fatalf("Identificar(%q) = %d; se esperaba %d", c.identificador, got, c.esperar)
			}
		})
	}
}

// TestNoRevelaExistenciaDeCuenta es el corazón de RF-02: un identificador no
// registrado y uno malformado deben producir EXACTAMENTE el mismo desenlace, de
// modo que la respuesta no permita distinguir si la cuenta existe.
func TestNoRevelaExistenciaDeCuenta(t *testing.T) {
	s := servicioConRegistrados("juez.azul@tribunal")

	noRegistrado := s.Identificar("cuenta.inexistente@tribunal")
	malformado := s.Identificar("inyección'; DROP--")

	if noRegistrado != Denegado || malformado != Denegado {
		t.Fatalf("ambos casos deben ser Denegado; no=%d mal=%d", noRegistrado, malformado)
	}
	if noRegistrado != malformado {
		t.Fatal("el desenlace de cuenta inexistente e identificador inválido debe ser indistinguible")
	}
}
