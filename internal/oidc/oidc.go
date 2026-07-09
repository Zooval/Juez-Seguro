// Package oidc implementa el inicio de sesión institucional por OpenID Connect
// (Authorization Code + PKCE) contra un proveedor de identidad como Microsoft
// Entra ID. Es un ADAPTADOR de frontera (regla §7.4): autentica al usuario ante
// el IdP y entrega su correo verificado; la autorización (Padrón, dominios, rol,
// sesión HMAC) sigue siendo del gateway, que no cambia hacia adentro.
//
// Toda la validación criptográfica del ID token (firma contra JWKS, emisor,
// audiencia, expiración, nonce) la hace la librería auditada
// github.com/coreos/go-oidc (regla §7.2: cero criptografía casera).
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Errores del flujo OIDC.
var (
	ErrEstadoDesconocido = errors.New("oidc: estado desconocido o ya usado")
	ErrTokenInvalido     = errors.New("oidc: el ID token no superó la validación")
	ErrSinCorreo         = errors.New("oidc: el ID token no trae correo")
)

// vidaSolicitud es cuánto puede tardar el usuario en completar el login en el
// IdP antes de que la solicitud caduque.
const vidaSolicitud = 10 * time.Minute

// Config describe el registro de la aplicación en el IdP.
type Config struct {
	// Emisor es la URL del emisor OIDC; para Entra ID:
	// https://login.microsoftonline.com/<tenant>/v2.0
	Emisor       string
	ClientID     string
	ClientSecret string
	// RedirectURL es la URL pública del callback registrada en el IdP
	// (p. ej. https://<dominio>/api/oauth/callback).
	RedirectURL string
}

// Identidad es el resultado de un login exitoso: el correo institucional
// verificado por el IdP. El gateway decide después si ese correo existe en el
// Padrón y qué rol tiene.
type Identidad struct {
	Correo string
}

// Solicitud es un login iniciado: la URL a la que enviar el navegador y el
// estado anti-CSRF que la identifica.
type Solicitud struct {
	Estado string
	URL    string
}

// solicitudPendiente guarda los secretos efímeros de un login en curso.
type solicitudPendiente struct {
	verificadorPKCE string
	nonce           string
	expira          time.Time
}

// Autenticador ejecuta el flujo Authorization Code + PKCE contra el IdP.
type Autenticador struct {
	oauth       oauth2.Config
	verificador *gooidc.IDTokenVerifier

	mu         sync.Mutex
	pendientes map[string]solicitudPendiente
	reloj      func() time.Time
}

// NuevoAutenticador descubre el proveedor (documento .well-known) y arma el
// flujo. Falla si el emisor no responde o no coincide (protección contra
// suplantación del IdP).
func NuevoAutenticador(ctx context.Context, cfg Config) (*Autenticador, error) {
	proveedor, err := gooidc.NewProvider(ctx, cfg.Emisor)
	if err != nil {
		return nil, fmt.Errorf("oidc: descubriendo el proveedor: %w", err)
	}
	return &Autenticador{
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     proveedor.Endpoint(),
			Scopes:       []string{gooidc.ScopeOpenID, "email", "profile"},
		},
		verificador: proveedor.Verifier(&gooidc.Config{ClientID: cfg.ClientID}),
		pendientes:  make(map[string]solicitudPendiente),
		reloj:       time.Now,
	}, nil
}

// IniciarLogin genera estado anti-CSRF, nonce anti-replay y verificador PKCE,
// los retiene (uso único, con caducidad) y devuelve la URL de autorización del
// IdP a la que redirigir el navegador.
func (a *Autenticador) IniciarLogin() (Solicitud, error) {
	estado, err := aleatorioHex()
	if err != nil {
		return Solicitud{}, err
	}
	nonce, err := aleatorioHex()
	if err != nil {
		return Solicitud{}, err
	}
	verificadorPKCE := oauth2.GenerateVerifier()

	a.mu.Lock()
	a.purgarCaducadasLocked()
	a.pendientes[estado] = solicitudPendiente{
		verificadorPKCE: verificadorPKCE,
		nonce:           nonce,
		expira:          a.reloj().Add(vidaSolicitud),
	}
	a.mu.Unlock()

	url := a.oauth.AuthCodeURL(estado,
		oauth2.S256ChallengeOption(verificadorPKCE),
		gooidc.Nonce(nonce),
		// El IdP debe mostrar SIEMPRE el selector de cuenta: sin esto, la
		// sesión previa del proveedor (que vive horas) re-ingresa sola con la
		// última cuenta aunque el usuario haya salido de la consola, lo que
		// impide cambiar de cuenta en equipos compartidos.
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
	return Solicitud{Estado: estado, URL: url}, nil
}

// Completar canjea el código de autorización y valida el ID token de punta a
// punta (firma JWKS, emisor, audiencia, expiración y nonce). El estado es de un
// solo uso: reutilizarlo falla aunque el código sea legítimo.
func (a *Autenticador) Completar(ctx context.Context, estado, codigo string) (Identidad, error) {
	a.mu.Lock()
	pendiente, ok := a.pendientes[estado]
	delete(a.pendientes, estado) // uso único, incluso si falla después
	a.mu.Unlock()
	if !ok || a.reloj().After(pendiente.expira) {
		return Identidad{}, ErrEstadoDesconocido
	}

	token, err := a.oauth.Exchange(ctx, codigo, oauth2.VerifierOption(pendiente.verificadorPKCE))
	if err != nil {
		return Identidad{}, fmt.Errorf("%w: canje del código rechazado", ErrTokenInvalido)
	}
	crudo, ok := token.Extra("id_token").(string)
	if !ok || crudo == "" {
		return Identidad{}, fmt.Errorf("%w: la respuesta no trae id_token", ErrTokenInvalido)
	}

	idToken, err := a.verificador.Verify(ctx, crudo)
	if err != nil {
		return Identidad{}, fmt.Errorf("%w: %v", ErrTokenInvalido, err)
	}
	if idToken.Nonce != pendiente.nonce {
		return Identidad{}, fmt.Errorf("%w: nonce no coincide", ErrTokenInvalido)
	}

	// Entra ID entrega el correo en `email`; si el tenant no lo emite, el UPN
	// llega en `preferred_username` (el correo institucional).
	var claims struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identidad{}, fmt.Errorf("%w: claims ilegibles", ErrTokenInvalido)
	}
	correo := strings.ToLower(strings.TrimSpace(claims.Email))
	if correo == "" {
		correo = strings.ToLower(strings.TrimSpace(claims.PreferredUsername))
	}
	if correo == "" {
		return Identidad{}, ErrSinCorreo
	}
	return Identidad{Correo: correo}, nil
}

// purgarCaducadasLocked elimina solicitudes vencidas; se llama con el lock tomado.
func (a *Autenticador) purgarCaducadasLocked() {
	ahora := a.reloj()
	for estado, p := range a.pendientes {
		if ahora.After(p.expira) {
			delete(a.pendientes, estado)
		}
	}
}

func aleatorioHex() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oidc: generando aleatorio: %w", err)
	}
	return hex.EncodeToString(b), nil
}
