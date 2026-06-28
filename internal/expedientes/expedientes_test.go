package expedientes

import (
	"errors"
	"testing"

	"juezseguro/core/internal/acceso"
)

func TestAutorizarSEC06(t *testing.T) {
	exp := Expediente{ID: "EXP-042", JuezAsignado: "juez.azul@tribunal", NivelRequerido: NivelReservado}

	casos := []struct {
		nombre string
		sol    Solicitante
		quiero error
	}{
		{
			"juez asignado con nivel suficiente accede",
			Solicitante{Sujeto: "juez.azul@tribunal", Rol: acceso.RolJuez, Nivel: NivelReservado},
			nil,
		},
		{
			"juez asignado con nivel superior accede",
			Solicitante{Sujeto: "juez.azul@tribunal", Rol: acceso.RolJuez, Nivel: NivelSecreto},
			nil,
		},
		{
			"rol sin permiso (auditor) es denegado",
			Solicitante{Sujeto: "juez.azul@tribunal", Rol: acceso.RolAuditor, Nivel: NivelSecreto},
			ErrSinPermiso,
		},
		{
			"juez NO asignado es denegado",
			Solicitante{Sujeto: "juez.rojo@tribunal", Rol: acceso.RolJuez, Nivel: NivelSecreto},
			ErrNoAsignado,
		},
		{
			"juez asignado con nivel insuficiente es denegado",
			Solicitante{Sujeto: "juez.azul@tribunal", Rol: acceso.RolJuez, Nivel: NivelPublico},
			ErrNivelInsuficiente,
		},
	}

	for _, c := range casos {
		if err := Autorizar(exp, c.sol); !errors.Is(err, c.quiero) {
			t.Errorf("%s: se obtuvo %v, se esperaba %v", c.nombre, err, c.quiero)
		}
	}
}

func TestAutorizarDeniegaPorDefectoConRolDesconocido(t *testing.T) {
	exp := Expediente{ID: "EXP-1", JuezAsignado: "x", NivelRequerido: NivelPublico}
	err := Autorizar(exp, Solicitante{Sujeto: "x", Rol: acceso.Rol("desconocido"), Nivel: NivelSecreto})
	if !errors.Is(err, ErrSinPermiso) {
		t.Fatalf("un rol desconocido debe denegarse por defecto, se obtuvo %v", err)
	}
}
