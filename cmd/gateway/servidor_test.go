package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"juezseguro/core/internal/acceso"
	"juezseguro/core/internal/identidad"
	"juezseguro/core/internal/sesion"
)

func nuevoGatewayDePrueba() *Servidor {
	padron := &padronMemoria{}
	padron.registrar("juez.azul@tribunal")
	padron.registrar("admin@tribunal")

	roles := &rolesMemoria{}
	roles.AsignarRol("juez.azul@tribunal", acceso.RolJuez)
	roles.AsignarRol("admin@tribunal", acceso.RolAdministrador)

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
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("un juez debería poder emitir fallo: %d %s", rec.Code, rec.Body)
	}
}

func TestAccionDenegadaPorRol(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "admin@tribunal")
	rec := peticion(t, srv, "/accion", peticionAccion{
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un administrador NO debería emitir fallo: se esperaba 403, fue %d", rec.Code)
	}
}

func TestAccionConCredencialReutilizadaSeRechaza(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	accion := peticionAccion{Sujeto: tok.Sujeto, Nonce: tok.Nonce, Firma: tok.Firma, Funcion: string(acceso.FuncEmitirFallo)}

	if rec := peticion(t, srv, "/accion", accion); rec.Code != http.StatusOK {
		t.Fatalf("el primer uso debería autorizarse: %d", rec.Code)
	}
	// Reutilizar la misma credencial (mismo nonce) debe detectarse.
	if rec := peticion(t, srv, "/accion", accion); rec.Code != http.StatusUnauthorized {
		t.Fatalf("la reutilización debería rechazarse con 401, fue %d", rec.Code)
	}
}

func TestAccionConFirmaAlteradaSeRechaza(t *testing.T) {
	srv := nuevoGatewayDePrueba()
	tok := identificar(t, srv, "juez.azul@tribunal")
	rec := peticion(t, srv, "/accion", peticionAccion{
		Sujeto: tok.Sujeto, Nonce: tok.Nonce, Firma: "00" + tok.Firma[2:], Funcion: string(acceso.FuncEmitirFallo),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("una firma alterada debería dar 401, fue %d", rec.Code)
	}
}
