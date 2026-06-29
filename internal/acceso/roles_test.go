package acceso

import (
	"errors"
	"reflect"
	"testing"
)

func TestPermisosPorRol(t *testing.T) {
	casos := []struct {
		nombre  string
		rol     Rol
		funcion Funcion
		permite bool
	}{
		{"juez emite fallo", RolJuez, FuncEmitirFallo, true},
		{"juez firma fallo", RolJuez, FuncFirmarFallo, true},
		{"administrador NO emite fallo (exclusivo de juez)", RolAdministrador, FuncEmitirFallo, false},
		{"operador NO emite fallo", RolOperadorTecnico, FuncEmitirFallo, false},
		{"operador NO revisa auditoría", RolOperadorTecnico, FuncRevisarAuditoria, false},
		{"auditor consulta logs", RolAuditor, FuncConsultarLogs, true},
		{"juez NO consulta logs", RolJuez, FuncConsultarLogs, false},
		{"secretario gestiona expedientes", RolSecretario, FuncGestionarExpedientes, true},
		{"secretario NO emite fallo (no juzga)", RolSecretario, FuncEmitirFallo, false},
		{"juez NO gestiona expedientes (no se autoasigna)", RolJuez, FuncGestionarExpedientes, false},
		{"administrador NO gestiona expedientes", RolAdministrador, FuncGestionarExpedientes, false},
		{"administrador gestiona roles", RolAdministrador, FuncGestionarRoles, true},
		{"juez NO gestiona roles", RolJuez, FuncGestionarRoles, false},
		{"rol desconocido deniega", Rol("hacker"), FuncEmitirFallo, false},
		{"función desconocida deniega", RolJuez, Funcion("borrar_todo"), false},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := Puede(c.rol, c.funcion); got != c.permite {
				t.Fatalf("Puede(%q,%q)=%v; se esperaba %v", c.rol, c.funcion, got, c.permite)
			}
			err := Autorizar(c.rol, c.funcion)
			if c.permite && err != nil {
				t.Fatalf("Autorizar debería permitir: %v", err)
			}
			if !c.permite && !errors.Is(err, ErrNoAutorizado) {
				t.Fatalf("Autorizar debería devolver ErrNoAutorizado, dio %v", err)
			}
		})
	}
}

func TestFuncionesDeCargaSoloLasDelRol(t *testing.T) {
	got := FuncionesDe(RolJuez)
	want := []Funcion{FuncConsultarExpediente, FuncEmitirFallo, FuncFirmarFallo} // orden estable
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FuncionesDe(juez)=%v; se esperaba %v", got, want)
	}
	if len(FuncionesDe(Rol("desconocido"))) != 0 {
		t.Fatal("un rol desconocido no debe cargar ninguna función")
	}
}

// almacenFalso y auditorFalso simulan la persistencia de roles y la auditoría.
type almacenFalso struct {
	roles map[string]Rol
}

func (a *almacenFalso) RolDe(sujeto string) (Rol, bool) {
	r, ok := a.roles[sujeto]
	return r, ok
}
func (a *almacenFalso) AsignarRol(sujeto string, rol Rol) {
	if a.roles == nil {
		a.roles = make(map[string]Rol)
	}
	a.roles[sujeto] = rol
}

type auditorFalso struct {
	cambios []string
}

func (a *auditorFalso) RegistrarCambioRol(sujeto string, ant, nuevo Rol) {
	a.cambios = append(a.cambios, string(ant)+"->"+string(nuevo))
}

func TestCambiarRolRequiereAdminYSeAudita(t *testing.T) {
	almacen := &almacenFalso{roles: map[string]Rol{"pepe": RolOperadorTecnico}}
	auditor := &auditorFalso{}
	g := NuevoGestorRoles(almacen, auditor)

	// Un juez no puede gestionar roles.
	if err := g.CambiarRol(RolJuez, "pepe", RolAuditor); !errors.Is(err, ErrNoAutorizado) {
		t.Fatalf("un no-administrador no debería poder cambiar roles: %v", err)
	}
	if len(auditor.cambios) != 0 {
		t.Fatal("no debió auditarse un cambio rechazado")
	}

	// El administrador sí, y queda auditado.
	if err := g.CambiarRol(RolAdministrador, "pepe", RolAuditor); err != nil {
		t.Fatalf("el administrador debería poder cambiar el rol: %v", err)
	}
	if r, _ := almacen.RolDe("pepe"); r != RolAuditor {
		t.Fatalf("el rol no se actualizó: %v", r)
	}
	if len(auditor.cambios) != 1 || auditor.cambios[0] != "operador_tecnico->auditor" {
		t.Fatalf("el cambio de rol debió auditarse, hubo %v", auditor.cambios)
	}

	// Rol nuevo inexistente se rechaza.
	if err := g.CambiarRol(RolAdministrador, "pepe", Rol("rey")); !errors.Is(err, ErrRolDesconocido) {
		t.Fatalf("se esperaba ErrRolDesconocido, dio %v", err)
	}
}
