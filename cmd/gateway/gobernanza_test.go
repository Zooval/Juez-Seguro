package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"juezseguro/core/internal/gobernanza"
)

type firmante struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func nuevoFirmante(t *testing.T) firmante {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}
	return firmante{pub: pub, priv: priv}
}

func (f firmante) aprobacionJSON(sol gobernanza.SolicitudCambioCritico) aprobacionJSON {
	return aprobacionJSON{
		ClavePublica: hex.EncodeToString(f.pub),
		Firma:        hex.EncodeToString(ed25519.Sign(f.priv, sol.BytesCanonicos())),
	}
}

// gatewayConGobernanza arma un gateway de prueba con una política 2-de-3.
func gatewayConGobernanza(t *testing.T) (*Servidor, [3]firmante) {
	t.Helper()
	srv := nuevoGatewayDePrueba()
	fs := [3]firmante{nuevoFirmante(t), nuevoFirmante(t), nuevoFirmante(t)}
	pol, err := gobernanza.NuevaPolitica([][]byte{fs[0].pub, fs[1].pub, fs[2].pub}, 2)
	if err != nil {
		t.Fatalf("política: %v", err)
	}
	srv.ConGobernanza(pol)
	return srv, fs
}

func solicitud() gobernanza.SolicitudCambioCritico {
	return gobernanza.SolicitudCambioCritico{
		Operacion: gobernanza.DesactivarInmutabilidad,
		Nonce:     "018f9b3e-0000-7000-8000-0000000000aa",
		Motivo:    "prueba",
	}
}

func TestCambioCriticoBloqueadoSinQuorum(t *testing.T) {
	srv, fs := gatewayConGobernanza(t)
	tok := identificar(t, srv, "admin@tribunal")
	sol := solicitud()

	// Un administrador con UNA sola aprobación: la operación se bloquea (SEC-30).
	pet := peticionCambioCritico{
		Sesion:       tok,
		Operacion:    string(sol.Operacion),
		Nonce:        sol.Nonce,
		Motivo:       sol.Motivo,
		Aprobaciones: []aprobacionJSON{fs[0].aprobacionJSON(sol)},
	}
	rec := peticion(t, srv, "/gobernanza/cambio-critico", pet)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("se esperaba 403 (bloqueado), fue %d: %s", rec.Code, rec.Body)
	}
	var resp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["estado"] != "bloqueado" {
		t.Fatalf("estado = %q; se esperaba bloqueado", resp["estado"])
	}
}

func TestCambioCriticoAutorizadoConQuorum(t *testing.T) {
	srv, fs := gatewayConGobernanza(t)
	tok := identificar(t, srv, "admin@tribunal")
	sol := solicitud()

	pet := peticionCambioCritico{
		Sesion:       tok,
		Operacion:    string(sol.Operacion),
		Nonce:        sol.Nonce,
		Motivo:       sol.Motivo,
		Aprobaciones: []aprobacionJSON{fs[0].aprobacionJSON(sol), fs[1].aprobacionJSON(sol)},
	}
	rec := peticion(t, srv, "/gobernanza/cambio-critico", pet)
	if rec.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 (autorizado), fue %d: %s", rec.Code, rec.Body)
	}
	var resp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["estado"] != "autorizado" {
		t.Fatalf("estado = %q; se esperaba autorizado", resp["estado"])
	}
}

func TestCambioCriticoRequiereAdministrador(t *testing.T) {
	srv, fs := gatewayConGobernanza(t)
	// Un juez, aunque traiga quórum válido, no puede ni iniciar la solicitud.
	tok := identificar(t, srv, "juez.azul@tribunal")
	sol := solicitud()

	pet := peticionCambioCritico{
		Sesion:       tok,
		Operacion:    string(sol.Operacion),
		Nonce:        sol.Nonce,
		Motivo:       sol.Motivo,
		Aprobaciones: []aprobacionJSON{fs[0].aprobacionJSON(sol), fs[1].aprobacionJSON(sol)},
	}
	rec := peticion(t, srv, "/gobernanza/cambio-critico", pet)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("un no-administrador debía recibir 403, fue %d", rec.Code)
	}
}

func TestCambioCriticoDeshabilitadoSinPolitica(t *testing.T) {
	srv := nuevoGatewayDePrueba() // sin ConGobernanza
	tok := identificar(t, srv, "admin@tribunal")
	pet := peticionCambioCritico{Sesion: tok, Operacion: string(gobernanza.DesactivarCifrado), Nonce: "n"}
	rec := peticion(t, srv, "/gobernanza/cambio-critico", pet)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sin política debía dar 503, fue %d", rec.Code)
	}
}
