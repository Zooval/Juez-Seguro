package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/auditoria"
	"juezseguro/core/internal/expedientes"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/sesion"
	"juezseguro/core/internal/transito"
)

func nuevoGatewayDePrueba() *Servidor {
	padron := &padronMemoria{}
	padron.registrar("juez.azul@tribunal")
	padron.registrar("admin@tribunal")

	padron.registrar("auditor@tribunal")

	roles := &rolesMemoria{}
	roles.AsignarRol("juez.azul@tribunal", acceso.RolJuez)
	roles.AsignarRol("admin@tribunal", acceso.RolAdministrador)
	roles.AsignarRol("auditor@tribunal", acceso.RolAuditor)

	sink := sinkLog{}
	identificador := identidad.NuevoServicio(padron)
	autenticador := sesion.NuevoAutenticador([]byte("clave-hmac-de-prueba"), &noncesMemoria{}, sink)
	control := acceso.NuevoControlIntentos(time.Now, sink)
	return NuevoServidor(identificador, autenticador, control, roles)
}

func peticion(t *testing.T, srv *Servidor, ruta string, cuerpo any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if cuerpo != nil {
		_ = json.NewEncoder(&buf).Encode(cuerpo)
	}
	req := httptest.NewRequest(http.MethodPost, ruta, &buf)
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, req)
	return rec
}

func identificar(t *testing.T, srv *Servidor, id string) tokenSesion {
	t.Helper()
	rec := peticion(t, srv, "/identificacion", peticionIdentificacion{Identificador: id})
	if rec.Code != http.StatusOK {
		t.Fatalf("identificación de %q falló: %d %s", id, rec.Code, rec.Body)
	}
	var tok tokenSesion
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatalf("token inválido: %v", err)
	}
	return tok
}

func TestDepuracionEliminaMetadatosDeRed(t *testing.T) {
	var vistas http.Header
	var remoto string
	interno := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vistas = r.Header.Clone()
		remoto = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/salud", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("User-Agent", "EvilBrowser/9")
	req.Header.Set("Sec-CH-UA-Platform", "Windows")
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.9:55555"

	conDepuracion(interno).ServeHTTP(httptest.NewRecorder(), req)

	// SEC-26: el handler interno (y por tanto el paquete hacia los microservicios)
	// no debe ver IP de origen ni huellas del navegador.
	for _, sensible := range []string{"X-Forwarded-For", "User-Agent", "Sec-CH-UA-Platform"} {
		if vistas.Get(sensible) != "" {
			t.Errorf("el handler no debió ver el metadato sensible %q", sensible)
		}
	}
	if vistas.Get("Content-Type") == "" {
		t.Error("no debe eliminar encabezados funcionales (Content-Type)")
	}
	if remoto != transito.DireccionAnonimizada {
		t.Errorf("la dirección de origen no se anonimizó: %q", remoto)
	}
}

func TestAuditoriaSoloElAuditorConsultaYFiltra(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	registro := auditoria.NuevoRegistroMemoria()
	srv.ConAuditoria(registro)

	ahora := time.Now()
	registro.Registrar(auditoria.Evento{Marca: ahora, Tipo: "sesion_iniciada", Sujeto: "juez.azul@tribunal"})
	registro.Registrar(auditoria.Evento{Marca: ahora, Tipo: "fallo_emitido", Sujeto: "juez.azul@tribunal", EstadoValidacion: "encolado"})

	// SEC-20: el auditor consulta y obtiene todos los eventos.
	rec := peticion(t, srv, "/auditoria", peticionAuditoria{Sesion: identificar(t, srv, "auditor@tribunal")})
	if rec.Code != http.StatusOK {
		t.Fatalf("el auditor debería consultar logs: %d %s", rec.Code, rec.Body)
	}
	var eventos []auditoria.Evento
	if err := json.Unmarshal(rec.Body.Bytes(), &eventos); err != nil {
		t.Fatalf("respuesta de auditoría inválida: %v", err)
	}
	if len(eventos) != 2 {
		t.Fatalf("se esperaban 2 eventos, fueron %d", len(eventos))
	}

	// SEC-20: filtro por tipo de evento.
	rec = peticion(t, srv, "/auditoria", peticionAuditoria{
		Sesion: identificar(t, srv, "auditor@tribunal"),
		Filtro: filtroAuditoria{Tipo: "fallo_emitido"},
	})
	eventos = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &eventos); err != nil {
		t.Fatalf("respuesta filtrada inválida: %v", err)
	}
	if rec.Code != http.StatusOK || len(eventos) != 1 || eventos[0].EstadoValidacion != "encolado" {
		t.Fatalf("filtro por tipo incorrecto: %d %+v", rec.Code, eventos)
	}

	// SEC-20: un rol no auditor (juez) es denegado.
	rec = peticion(t, srv, "/auditoria", peticionAuditoria{Sesion: identificar(t, srv, "juez.azul@tribunal")})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un juez NO debería consultar logs: se esperaba 403, fue %d", rec.Code)
	}
}

func TestExpedienteControlDeAccesoSEC06(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	store := &expedientesMemoria{}
	store.registrarExpediente(expedientes.Expediente{ID: "EXP-042", JuezAsignado: "juez.azul@tribunal", NivelRequerido: expedientes.NivelReservado})
	store.asignarNivel("juez.azul@tribunal", expedientes.NivelReservado)
	srv.ConExpedientes(store)

	// Juez asignado con nivel suficiente: 200.
	rec := peticion(t, srv, "/expediente", peticionExpediente{Sesion: identificar(t, srv, "juez.azul@tribunal"), ID: "EXP-042"})
	if rec.Code != http.StatusOK {
		t.Fatalf("el juez asignado debería ver su expediente: %d %s", rec.Code, rec.Body)
	}

	// Auditor (rol sin permiso de expedientes): 403.
	rec = peticion(t, srv, "/expediente", peticionExpediente{Sesion: identificar(t, srv, "auditor@tribunal"), ID: "EXP-042"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un auditor NO debería ver expedientes: se esperaba 403, fue %d", rec.Code)
	}

	// Expediente inexistente: 404.
	rec = peticion(t, srv, "/expediente", peticionExpediente{Sesion: identificar(t, srv, "juez.azul@tribunal"), ID: "NO-EXISTE"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("un expediente inexistente debería dar 404, fue %d", rec.Code)
	}
}

func TestIdentificacionExitosaEmiteToken(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	if tok.Sujeto != "juez.azul@tribunal" || tok.Nonce == "" || tok.Firma == "" {
		t.Fatalf("token incompleto: %+v", tok)
	}
}

func TestIdentificacionDesconocidaNoRevela(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	rec := peticion(t, srv, "/identificacion", peticionIdentificacion{Identificador: "intruso@tribunal"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("se esperaba 401 genérico, fue %d", rec.Code)
	}
}

func TestLockoutTrasCincoFallos(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	for i := 0; i < acceso.MaxIntentosFallidos; i++ {
		peticion(t, srv, "/identificacion", peticionIdentificacion{Identificador: "intruso@tribunal"})
	}
	// El siguiente intento debe estar bloqueado (429).
	rec := peticion(t, srv, "/identificacion", peticionIdentificacion{Identificador: "intruso@tribunal"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("se esperaba 429 por bloqueo, fue %d", rec.Code)
	}
}

func TestAccionAutorizadaPorRol(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/accion", peticionAccion{
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("un juez debería poder emitir fallo: %d %s", rec.Code, rec.Body)
	}
}

func TestAccionDenegadaPorRol(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/accion", peticionAccion{
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un administrador NO debería emitir fallo: se esperaba 403, fue %d", rec.Code)
	}
}

func TestAccionSesionReutilizableDentroDeVentana(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	accion := peticionAccion{Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo)}

	// La credencial de SESIÓN es reutilizable dentro de su ventana de validez
	// (modelo web): varias peticiones con el mismo token deben autorizarse. El
	// anti-replay del acto sensible (un fallo concreto) lo aporta el nonce del
	// propio sobre y su ventana en el validador, no la sesión.
	for i := 0; i < 3; i++ {
		if rec := peticion(t, srv, "/accion", accion); rec.Code != http.StatusOK {
			t.Fatalf("uso %d de la sesión vigente debería autorizarse: %d", i, rec.Code)
		}
	}
}

func TestAccionConFirmaAlteradaSeRechaza(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/accion", peticionAccion{
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: "00" + tok.Firma[2:], Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("una firma alterada debería dar 401, fue %d", rec.Code)
	}
}
