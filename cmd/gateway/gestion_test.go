package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/sesion"
)

// sorteoFijo fija el índice del sorteo para pruebas deterministas.
type sorteoFijo struct{ indice int }

func (f sorteoFijo) Intn(int) (int, error) { return f.indice, nil }

// gatewayGestion arma un gateway con gestión de expedientes y provisioning, con
// cuentas sembradas y dos jueces de distinto nivel. Devuelve el servidor y los
// almacenes para inspección de caja blanca.
func gatewayGestion(t *testing.T, sorteo expedientes.FuenteAleatoria) (*Servidor, *rolesMemoria, *expedientesMemoria) {
	t.Helper()
	padron := &padronMemoria{}
	roles := &rolesMemoria{}
	for _, c := range []struct {
		id  string
		rol acceso.Rol
	}{
		{"admin@tribunal", acceso.RolAdministrador},
		{"secretario@tribunal", acceso.RolSecretario},
		{"juez.azul@tribunal", acceso.RolJuez},
		{"juez.rojo@tribunal", acceso.RolJuez},
	} {
		padron.registrar(c.id)
		roles.AsignarRol(c.id, c.rol)
	}
	store := &expedientesMemoria{}
	store.registrarJuez("juez.azul@tribunal", expedientes.NivelReservado)
	store.registrarJuez("juez.rojo@tribunal", expedientes.NivelSecreto)

	sink := sinkAuditoria{registro: auditoria.NuevoRegistroMemoria()}
	identificador := identidad.NuevoServicio(padron)
	autenticador := sesion.NuevoAutenticador([]byte("clave-hmac-de-prueba"), &noncesMemoria{}, sink)
	control := acceso.NuevoControlIntentos(time.Now, sink)
	gestor := acceso.NuevoGestorRoles(roles, sink)

	srv := NuevoServidor(identificador, autenticador, control, roles).
		ConAuditoria(auditoria.NuevoRegistroMemoria()).
		ConExpedientes(store).
		ConGestionExpedientes(store).
		ConProvisioning(padron, gestor).
		ConFuenteSorteo(sorteo)
	return srv, roles, store
}

func TestSecretarioCreaYAsignaPorSorteo(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{indice: 0})
	tok := identificar(t, srv, "secretario@tribunal")

	// Nivel reservado: candidatos [juez.azul, juez.rojo] (ordenados); índice 0 → azul.
	rec := peticion(t, srv, "/expedientes", peticionCrearExpediente{
		Sesion:    tok,
		Numero:    "17282-2026-00100",
		Delito:    "Robo — Art. 189 COIP",
		Fiscalia:  "Fiscalía 3 de Pichincha",
		Procesado: "J. Pérez",
		Defensor:  "Defensoría Pública",
		Victima:   "M. Salas",
		Acusacion: "Dictamen acusatorio por robo con fuerza",
		Hechos:    "Sustracción de bienes el 2026-05-14",
		Pruebas:   []string{"Pericia dactiloscópica", "  ", "Testimonio de la víctima"},
		Nivel:     int(expedientes.NivelReservado),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("crear expediente debería dar 201, dio %d %s", rec.Code, rec.Body)
	}
	// La identidad del ponente NO viaja a secretaría (jueces sin rostro): la
	// respuesta trae el acta (id, número, estado) sin juez_asignado.
	var resp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if _, filtrado := resp["juez_asignado"]; filtrado {
		t.Fatalf("la respuesta no debe revelar al juez sorteado: %v", resp)
	}
	if resp["numero"] != "17282-2026-00100" || resp["estado"] != string(expedientes.EstadoPendiente) {
		t.Fatalf("acta incompleta: %v", resp)
	}
	// La causa quedó registrada y asignada, con la ficha completa persistida y
	// las pruebas vacías descartadas.
	exps := store.DeJuez("juez.azul@tribunal")
	if len(exps) != 1 || exps[0].Numero != "17282-2026-00100" {
		t.Fatalf("la causa no quedó asignada al juez: %+v", exps)
	}
	e := exps[0]
	if e.Delito != "Robo — Art. 189 COIP" || e.Partes.Defensor != "Defensoría Pública" ||
		e.Partes.Victima != "M. Salas" || e.Acusacion == "" || len(e.Pruebas) != 2 {
		t.Fatalf("la ficha de la causa no se persistió completa: %+v", e)
	}
}

func TestCrearExpedienteDenegadoSiNoEsSecretario(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "juez.azul@tribunal") // un juez no asigna causas
	rec := peticion(t, srv, "/expedientes", peticionCrearExpediente{
		Sesion: tok, Numero: "X", Procesado: "Y", Nivel: int(expedientes.NivelReservado),
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un juez no debe poder crear/asignar expedientes; dio %d %s", rec.Code, rec.Body)
	}
}

func TestCrearExpedienteSinJuecesElegiblesDa409(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	// Solo hay jueces de nivel <= Secreto; pedimos una causa que ninguno cubre
	// quitando elegibilidad: reusamos un nivel sin jueces creando un store nuevo.
	store.jueces = map[string]expedientes.NivelAutorizacion{} // ningún juez elegible
	tok := identificar(t, srv, "secretario@tribunal")
	rec := peticion(t, srv, "/expedientes", peticionCrearExpediente{
		Sesion: tok, Numero: "2026-00101", Procesado: "Z", Nivel: int(expedientes.NivelReservado),
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("sin jueces elegibles debería dar 409, dio %d %s", rec.Code, rec.Body)
	}
}

func TestProvisionarUsuarioPorAdmin(t *testing.T) {
	srv, roles, store := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios", peticionProvision{
		Sesion: tok, Identificador: "juez.nuevo@tribunal", Rol: string(acceso.RolJuez), Nivel: int(expedientes.NivelSecreto),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("el admin debería poder provisionar; dio %d %s", rec.Code, rec.Body)
	}
	if rol, ok := roles.RolDe("juez.nuevo@tribunal"); !ok || rol != acceso.RolJuez {
		t.Fatalf("el rol no se asignó: %v %v", rol, ok)
	}
	// El nuevo juez es elegible para el sorteo en su nivel.
	elegibles := store.JuecesElegibles(expedientes.NivelSecreto)
	if !contiene(elegibles, "juez.nuevo@tribunal") {
		t.Fatalf("el nuevo juez debería ser elegible: %v", elegibles)
	}
}

func TestProvisionarDenegadoSiNoEsAdmin(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "secretario@tribunal")
	rec := peticion(t, srv, "/usuarios", peticionProvision{
		Sesion: tok, Identificador: "x@tribunal", Rol: string(acceso.RolJuez), Nivel: 0,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("solo el admin provisiona; dio %d %s", rec.Code, rec.Body)
	}
}

func TestProvisionarRolDesconocidoDa400(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios", peticionProvision{
		Sesion: tok, Identificador: "x@tribunal", Rol: "rey", Nivel: 0,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("un rol desconocido debería dar 400, dio %d %s", rec.Code, rec.Body)
	}
}

func TestMisExpedientesListaSoloLosDelJuez(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-A", Numero: "2026-1", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
		Partes: expedientes.Partes{Procesado: "Ana"},
	})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-B", Numero: "2026-2", JuezAsignado: "juez.rojo@tribunal",
		NivelRequerido: expedientes.NivelSecreto, Estado: expedientes.EstadoPendiente,
		Partes: expedientes.Partes{Procesado: "Beto"},
	})

	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/mis-expedientes", peticionMisExpedientes{Sesion: tok})
	if rec.Code != http.StatusOK {
		t.Fatalf("mis-expedientes debería dar 200, dio %d %s", rec.Code, rec.Body)
	}
	var lista []resumenExpediente
	_ = json.Unmarshal(rec.Body.Bytes(), &lista)
	if len(lista) != 1 || lista[0].ID != "EXP-A" {
		t.Fatalf("el juez azul solo debe ver su causa EXP-A: %+v", lista)
	}
}

func TestIdentificacionRestringidaPorDominio(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	srv.ConDominios([]string{"epn.edu.ec"})

	// Cuenta fuera del dominio permitido: denegada (aunque estuviera registrada).
	rec := peticion(t, srv, "/identificacion", peticionIdentificacion{Identificador: "juez.azul@tribunal"})
	if rec.Code == http.StatusOK {
		t.Fatalf("un dominio no permitido no debe identificar; dio %d %s", rec.Code, rec.Body)
	}
}

func TestDominioAceptadoSinRestriccionPermiteTodo(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	if !srv.dominioAceptado("cualquiera@loquesea.com") {
		t.Fatal("sin allowlist configurada, cualquier dominio debe aceptarse")
	}
	srv.ConDominios([]string{"epn.edu.ec"})
	if srv.dominioAceptado("x@otra.com") {
		t.Fatal("un dominio fuera de la allowlist debe rechazarse")
	}
	if !srv.dominioAceptado("m.andrade@EPN.EDU.EC") {
		t.Fatal("la comparación de dominio debe ser insensible a mayúsculas")
	}
}

func contiene(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
