package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/contracts"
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
		ConBaja(padron, roles).
		ConMensajes(&mensajesMemoria{}).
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

func TestBajaJuezReasignaPendientesYLoRetiraDeTodo(t *testing.T) {
	srv, roles, store := gatewayGestion(t, sorteoFijo{indice: 0})
	// Causa PENDIENTE de azul (reservada: rojo, de nivel secreto, puede recibirla)
	// y una RESUELTA que debe conservar su registro histórico intacto.
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-P", Numero: "2026-1", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
	})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-R", Numero: "2026-2", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoResuelto,
	})

	// Sesión viva del juez ANTES de la baja: debe quedar inservible después.
	tokAzul := identificar(t, srv, "juez.azul@tribunal")

	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "juez.azul@tribunal"})
	if rec.Code != http.StatusOK {
		t.Fatalf("la baja debería dar 200, dio %d %s", rec.Code, rec.Body)
	}

	// La pendiente se re-sorteó al único candidato restante (rojo); la resuelta
	// conserva al juez original (registro histórico).
	if exp, _ := store.Expediente("EXP-P"); exp.JuezAsignado != "juez.rojo@tribunal" {
		t.Fatalf("la causa pendiente debió reasignarse a juez.rojo: %+v", exp)
	}
	if exp, _ := store.Expediente("EXP-R"); exp.JuezAsignado != "juez.azul@tribunal" {
		t.Fatalf("la causa resuelta no debe tocarse: %+v", exp)
	}
	// Fuera del padrón de habilitaciones, del rol y de las cuentas.
	if contiene(store.JuecesElegibles(expedientes.NivelPublico), "juez.azul@tribunal") {
		t.Fatal("el juez dado de baja no debe seguir siendo elegible para sorteos")
	}
	if _, tiene := roles.RolDe("juez.azul@tribunal"); tiene {
		t.Fatal("el juez dado de baja no debe conservar rol")
	}
	// Su sesión previa ya no autoriza nada (sin rol = denegación por defecto).
	rec = peticion(t, srv, "/mis-expedientes", peticionMisExpedientes{Sesion: tokAzul})
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("una cuenta dada de baja no debe operar; dio %d %s", rec.Code, rec.Body)
	}
}

func TestBajaJuezSinReemplazoFallaCerradaSinMutar(t *testing.T) {
	srv, roles, store := gatewayGestion(t, sorteoFijo{indice: 0})
	// Causa SECRETA pendiente de rojo: azul (reservado) no alcanza el nivel, no
	// hay reemplazo → la baja entera debe rechazarse sin tocar nada.
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-S", Numero: "2026-3", JuezAsignado: "juez.rojo@tribunal",
		NivelRequerido: expedientes.NivelSecreto, Estado: expedientes.EstadoPendiente,
	})

	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "juez.rojo@tribunal"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("sin juez de reemplazo la baja debería dar 409, dio %d %s", rec.Code, rec.Body)
	}
	// Nada mutó: sigue con rol, elegible y con su causa.
	if _, tiene := roles.RolDe("juez.rojo@tribunal"); !tiene {
		t.Fatal("la baja rechazada no debe quitar el rol")
	}
	if !contiene(store.JuecesElegibles(expedientes.NivelSecreto), "juez.rojo@tribunal") {
		t.Fatal("la baja rechazada no debe quitar la elegibilidad")
	}
	if exp, _ := store.Expediente("EXP-S"); exp.JuezAsignado != "juez.rojo@tribunal" {
		t.Fatalf("la baja rechazada no debe reasignar causas: %+v", exp)
	}
}

func TestBajaDenegadaSiNoEsAdmin(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "secretario@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "juez.azul@tribunal"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("solo el admin da de baja; dio %d %s", rec.Code, rec.Body)
	}
}

func TestBajaPropiaDenegada(t *testing.T) {
	srv, roles, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "admin@tribunal"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("la auto-baja debe rechazarse (ancla anti-bloqueo); dio %d %s", rec.Code, rec.Body)
	}
	if _, tiene := roles.RolDe("admin@tribunal"); !tiene {
		t.Fatal("el admin debe conservar su rol tras el rechazo")
	}
}

func TestBajaCuentaInexistenteDa404(t *testing.T) {
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "fantasma@tribunal"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("una cuenta inexistente debería dar 404, dio %d %s", rec.Code, rec.Body)
	}
}

func TestBajaDeRolNoJuezNoTocaExpedientes(t *testing.T) {
	srv, roles, store := gatewayGestion(t, sorteoFijo{})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-X", Numero: "2026-4", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
	})
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/usuarios/baja", peticionBaja{Sesion: tok, Identificador: "secretario@tribunal"})
	if rec.Code != http.StatusOK {
		t.Fatalf("la baja de un secretario debería dar 200, dio %d %s", rec.Code, rec.Body)
	}
	if _, tiene := roles.RolDe("secretario@tribunal"); tiene {
		t.Fatal("el secretario dado de baja no debe conservar rol")
	}
	if exp, _ := store.Expediente("EXP-X"); exp.JuezAsignado != "juez.azul@tribunal" {
		t.Fatalf("la baja de un no-juez no debe tocar causas: %+v", exp)
	}
}

// publicadorFalso cuenta las publicaciones (para verificar que un fallo
// denegado NO viaja a la cola).
type publicadorFalso struct{ publicados int }

func (p *publicadorFalso) Publicar(string, []byte) error {
	p.publicados++
	return nil
}

func sobreDePrueba() contracts.SobreFallo {
	return contracts.SobreFallo{
		Nonce:                "0197-prueba",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     []byte(`{"veredicto":"culpable"}`),
		FirmaGrupo:           []byte("firma"),
		ClavePublicaTribunal: []byte("clave"),
	}
}

func TestEmitirFalloMarcaLaCausaResuelta(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	pub := &publicadorFalso{}
	srv.ConPublicador(pub, "fallos.entrada")
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-C", Numero: "2026-9", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
	})

	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/fallos", peticionEmitirFallo{Sesion: tok, Fallo: sobreDePrueba(), ExpedienteID: "EXP-C"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("emitir con causa propia debería dar 202, dio %d %s", rec.Code, rec.Body)
	}
	if pub.publicados != 1 {
		t.Fatalf("el fallo debió encolarse una vez, se encoló %d", pub.publicados)
	}
	if exp, _ := store.Expediente("EXP-C"); exp.Estado != expedientes.EstadoResuelto {
		t.Fatalf("la causa debió quedar resuelta: %+v", exp)
	}
}

func TestEmitirFalloDeCausaAjenaSeDeniegaSinEncolar(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	pub := &publicadorFalso{}
	srv.ConPublicador(pub, "fallos.entrada")
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-D", Numero: "2026-10", JuezAsignado: "juez.rojo@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
	})

	tok := identificar(t, srv, "juez.azul@tribunal") // azul intenta cerrar la causa de rojo
	rec := peticion(t, srv, "/fallos", peticionEmitirFallo{Sesion: tok, Fallo: sobreDePrueba(), ExpedienteID: "EXP-D"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("emitir sobre causa ajena debería dar 403, dio %d %s", rec.Code, rec.Body)
	}
	if pub.publicados != 0 {
		t.Fatal("un fallo denegado no debe encolarse")
	}
	if exp, _ := store.Expediente("EXP-D"); exp.Estado != expedientes.EstadoPendiente {
		t.Fatalf("la causa ajena no debe cambiar de estado: %+v", exp)
	}
}

func TestEmitirFalloDeCausaYaResueltaDa409(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	pub := &publicadorFalso{}
	srv.ConPublicador(pub, "fallos.entrada")
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-E", Numero: "2026-11", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoResuelto,
	})

	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/fallos", peticionEmitirFallo{Sesion: tok, Fallo: sobreDePrueba(), ExpedienteID: "EXP-E"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("emitir sobre causa resuelta debería dar 409, dio %d %s", rec.Code, rec.Body)
	}
	if pub.publicados != 0 {
		t.Fatal("un fallo sobre causa resuelta no debe encolarse")
	}
}

func TestEmitirFalloSinExpedienteSigueFuncionando(t *testing.T) {
	// Compatibilidad: el cliente de escritorio no envía expediente_id.
	srv, _, _ := gatewayGestion(t, sorteoFijo{})
	pub := &publicadorFalso{}
	srv.ConPublicador(pub, "fallos.entrada")
	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/fallos", peticionEmitirFallo{Sesion: tok, Fallo: sobreDePrueba()})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("emitir sin expediente_id debería dar 202, dio %d %s", rec.Code, rec.Body)
	}
	if pub.publicados != 1 {
		t.Fatal("el fallo debió encolarse")
	}
}

func TestExpedientesRecientesListaSinRevelarJuez(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-R1", Numero: "2026-30", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
		Partes: expedientes.Partes{Procesado: "Ana"}, CreadoEn: time.Now(),
	})

	// La secretaría ve la causa; un rol sin gestión de causas, no.
	tok := identificar(t, srv, "secretario@tribunal")
	rec := peticion(t, srv, "/expedientes/recientes", peticionMisExpedientes{Sesion: tok})
	if rec.Code != http.StatusOK {
		t.Fatalf("recientes debería dar 200, dio %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "juez.azul") {
		t.Fatal("la lista de causas no debe revelar al juez asignado")
	}
	var lista []resumenExpediente
	_ = json.Unmarshal(rec.Body.Bytes(), &lista)
	if len(lista) != 1 || lista[0].Numero != "2026-30" || lista[0].Procesado != "Ana" {
		t.Fatalf("lista inesperada: %+v", lista)
	}

	tokJuez := identificar(t, srv, "juez.azul@tribunal")
	if rec := peticion(t, srv, "/expedientes/recientes", peticionMisExpedientes{Sesion: tokJuez}); rec.Code != http.StatusForbidden {
		t.Fatalf("un juez no gestiona causas; recientes debería dar 403, dio %d", rec.Code)
	}
}

func TestMensajeriaHiloEntreSecretariaYDespacho(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-M", Numero: "2026-20", JuezAsignado: "juez.azul@tribunal",
		NivelRequerido: expedientes.NivelReservado, Estado: expedientes.EstadoPendiente,
	})

	// La secretaría escribe al despacho de la causa (sin saber quién es el juez).
	tokSec := identificar(t, srv, "secretario@tribunal")
	rec := peticion(t, srv, "/mensajes", peticionEnviarMensaje{Sesion: tokSec, ExpedienteID: "EXP-M", Texto: "Se agregó el parte policial al expediente."})
	if rec.Code != http.StatusCreated {
		t.Fatalf("secretaría debería poder escribir; dio %d %s", rec.Code, rec.Body)
	}
	// El juez ponente responde.
	tokJuez := identificar(t, srv, "juez.azul@tribunal")
	rec = peticion(t, srv, "/mensajes", peticionEnviarMensaje{Sesion: tokJuez, ExpedienteID: "EXP-M", Texto: "Recibido; señalaré audiencia."})
	if rec.Code != http.StatusCreated {
		t.Fatalf("el juez asignado debería poder escribir; dio %d %s", rec.Code, rec.Body)
	}

	// El hilo muestra funciones, nunca identidades.
	rec = peticion(t, srv, "/mensajes/hilo", peticionHilo{Sesion: tokSec, ExpedienteID: "EXP-M"})
	if rec.Code != http.StatusOK {
		t.Fatalf("el hilo debería leerse; dio %d %s", rec.Code, rec.Body)
	}
	var hilo []mensajeVista
	_ = json.Unmarshal(rec.Body.Bytes(), &hilo)
	if len(hilo) != 2 || hilo[0].Remitente != remitenteSecretaria || hilo[1].Remitente != remitenteDespacho {
		t.Fatalf("hilo inesperado: %+v", hilo)
	}
	if strings.Contains(rec.Body.String(), "juez.azul") {
		t.Fatal("la identidad del juez no debe aparecer en el hilo")
	}
}

func TestMensajeriaDeniegaJuezAjenoYOtrosRoles(t *testing.T) {
	srv, _, store := gatewayGestion(t, sorteoFijo{})
	store.registrarExpediente(expedientes.Expediente{
		ID: "EXP-N", Numero: "2026-21", JuezAsignado: "juez.rojo@tribunal",
		NivelRequerido: expedientes.NivelSecreto, Estado: expedientes.EstadoPendiente,
	})

	// Un juez NO asignado no participa (ni leyendo).
	tok := identificar(t, srv, "juez.azul@tribunal")
	if rec := peticion(t, srv, "/mensajes/hilo", peticionHilo{Sesion: tok, ExpedienteID: "EXP-N"}); rec.Code != http.StatusForbidden {
		t.Fatalf("un juez ajeno no debe leer el hilo; dio %d %s", rec.Code, rec.Body)
	}
	// El administrador tampoco (separación de funciones).
	tok = identificar(t, srv, "admin@tribunal")
	if rec := peticion(t, srv, "/mensajes", peticionEnviarMensaje{Sesion: tok, ExpedienteID: "EXP-N", Texto: "hola"}); rec.Code != http.StatusForbidden {
		t.Fatalf("el admin no participa en la mensajería; dio %d %s", rec.Code, rec.Body)
	}
	// Causa inexistente → 404; mensaje vacío → 400.
	tok = identificar(t, srv, "secretario@tribunal")
	if rec := peticion(t, srv, "/mensajes", peticionEnviarMensaje{Sesion: tok, ExpedienteID: "EXP-NO", Texto: "x"}); rec.Code != http.StatusNotFound {
		t.Fatalf("causa inexistente debería dar 404; dio %d", rec.Code)
	}
	if rec := peticion(t, srv, "/mensajes", peticionEnviarMensaje{Sesion: tok, ExpedienteID: "EXP-N", Texto: "   "}); rec.Code != http.StatusBadRequest {
		t.Fatalf("mensaje vacío debería dar 400; dio %d", rec.Code)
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
