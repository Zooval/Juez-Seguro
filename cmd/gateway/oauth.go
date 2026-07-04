package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"

	"juezseguro/core/internal/identidad"
)

// oauthLogin inicia el login institucional OIDC: genera estado/nonce/PKCE y
// redirige el navegador al proveedor de identidad (Entra ID). Las superficies
// web (portal del juez, consolas) entran por aquí; el flujo débil de
// /identificacion queda para el cliente de escritorio hasta su migración.
func (s *Servidor) oauthLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		responderError(w, http.StatusServiceUnavailable, "inicio de sesión institucional no configurado")
		return
	}
	sol, err := s.oidc.IniciarLogin()
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo iniciar el login")
		return
	}
	http.Redirect(w, r, sol.URL, http.StatusFound)
}

// oauthCallback completa el login: valida el ID token (firma, emisor,
// audiencia, nonce — lo hace el autenticador OIDC) y aplica las MISMAS
// compuertas de autorización que la identificación clásica: bloqueo por
// intentos (SEC-05), allowlist de dominios (SEC-02) y pertenencia al Padrón.
// Si todo pasa, emite la credencial de sesión HMAC de siempre (SEC-04) y
// redirige a la superficie web con el token en el FRAGMENTO de la URL (#...):
// el fragmento nunca viaja al servidor ni queda en logs de acceso.
func (s *Servidor) oauthCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		responderError(w, http.StatusServiceUnavailable, "inicio de sesión institucional no configurado")
		return
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		// El IdP rechazó (usuario canceló, políticas del tenant, etc.).
		responderError(w, http.StatusUnauthorized, identidad.MensajeGenerico)
		return
	}
	ident, err := s.oidc.Completar(r.Context(), q.Get("state"), q.Get("code"))
	if err != nil {
		responderError(w, http.StatusUnauthorized, identidad.MensajeGenerico)
		return
	}
	correo := ident.Correo

	// Mismas compuertas que /identificacion; misma denegación genérica
	// anti-enumeración aunque el IdP ya haya autenticado a la persona: estar
	// autenticado NO implica estar en el Padrón judicial.
	if s.control.EstaBloqueado(correo) {
		responderError(w, http.StatusTooManyRequests, identidad.MensajeGenerico)
		return
	}
	if !s.dominioAceptado(correo) || s.identificador.Identificar(correo) != identidad.Identificado {
		if s.control.RegistrarFallo(correo) {
			responderError(w, http.StatusTooManyRequests, identidad.MensajeGenerico)
			return
		}
		responderError(w, http.StatusUnauthorized, identidad.MensajeGenerico)
		return
	}
	s.control.RegistrarExito(correo)

	nonce := nonceAleatorio()
	firma := s.autenticador.Firmar(correo, nonce)
	token := tokenSesion{Sujeto: correo, Nonce: nonce, Firma: hex.EncodeToString(firma)}

	cuerpo, err := json.Marshal(token)
	if err != nil {
		responderError(w, http.StatusInternalServerError, "no se pudo emitir la sesión")
		return
	}
	destino := s.oidcRutaExito + "#sesion=" + base64.RawURLEncoding.EncodeToString(cuerpo)
	http.Redirect(w, r, destino, http.StatusSeeOther)
}

// rutaExitoValida acepta solo rutas relativas al propio sitio (empiezan con "/"
// y no con "//"): evita usar el retorno del login como open redirect.
func rutaExitoValida(ruta string) bool {
	if ruta == "" || ruta[0] != '/' {
		return false
	}
	if len(ruta) > 1 && ruta[1] == '/' {
		return false
	}
	u, err := url.Parse(ruta)
	return err == nil && u.Host == "" && u.Scheme == ""
}
