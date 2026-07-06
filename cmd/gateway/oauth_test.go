package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"juezseguro/core/internal/oidc"
	"juezseguro/core/internal/sesion"
)

// idpFalso simula a Entra ID: descubrimiento, JWKS y endpoint de token que
// emite ID tokens RS256 firmados con una clave RSA de prueba.
type idpFalso struct {
	srv    *httptest.Server
	clave  *rsa.PrivateKey
	claims map[string]any
}

func nuevoIdpFalso(t *testing.T) *idpFalso {
	t.Helper()
	clave, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("clave RSA: %v", err)
	}
	f := &idpFalso{clave: clave, claims: map[string]any{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 f.srv.URL,
			"authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint":         f.srv.URL + "/token",
			"jwks_uri":               f.srv.URL + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		pub := &f.clave.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "clave-prueba",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cabecera := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"clave-prueba"}`))
		cuerpoJSON, _ := json.Marshal(f.claims)
		cuerpo := base64.RawURLEncoding.EncodeToString(cuerpoJSON)
		suma := sha256.Sum256([]byte(cabecera + "." + cuerpo))
		firma, _ := rsa.SignPKCS1v15(rand.Reader, f.clave, crypto.SHA256, suma[:])
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "acceso", "token_type": "Bearer",
			"id_token": cabecera + "." + cuerpo + "." + base64.RawURLEncoding.EncodeToString(firma),
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *idpFalso) emitiraPara(nonce, correo string) {
	f.claims = map[string]any{
		"iss": f.srv.URL, "aud": "cliente-prueba",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
		"nonce": nonce, "email": correo,
	}
}

// gatewayConOIDC arma el gateway de prueba con el login institucional activo.
func gatewayConOIDC(t *testing.T) (*Servidor, *idpFalso) {
	t.Helper()
	f := nuevoIdpFalso(t)
	auth, err := oidc.NuevoAutenticador(t.Context(), oidc.Config{
		Emisor:       f.srv.URL,
		ClientID:     "cliente-prueba",
		ClientSecret: "secreto-prueba",
		RedirectURL:  "https://juez.example/api/oauth/callback",
	})
	if err != nil {
		t.Fatalf("NuevoAutenticador: %v", err)
	}
	srv := nuevoGatewayDePrueba().ConOIDC(auth, "/app")
	return srv, f
}

func get(t *testing.T, srv *Servidor, ruta string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ruta, nil))
	return rec
}

func TestOauthLoginRedirigeAlIdP(t *testing.T) {
	srv, f := gatewayConOIDC(t)
	rec := get(t, srv, "/oauth/login")
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d; se esperaba 302", rec.Code)
	}
	destino, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(destino.String(), f.srv.URL) {
		t.Fatalf("no redirige al IdP: %q", rec.Header().Get("Location"))
	}
	q := destino.Query()
	if q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("faltan protecciones en la URL de autorización: %v", q)
	}
}

func TestOauthCallbackEmiteSesionValida(t *testing.T) {
	srv, f := gatewayConOIDC(t)

	// El navegador inicia el login; capturamos estado y nonce de la redirección.
	login := get(t, srv, "/oauth/login")
	destino, _ := url.Parse(login.Header().Get("Location"))
	estado, nonce := destino.Query().Get("state"), destino.Query().Get("nonce")

	// El IdP autentica a un juez del Padrón y devuelve al callback.
	f.emitiraPara(nonce, "juez.azul@tribunal")
	rec := get(t, srv, "/oauth/callback?state="+url.QueryEscape(estado)+"&code=codigo-falso")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback = %d (%s); se esperaba 303", rec.Code, rec.Body)
	}

	// La redirección lleva la sesión en el fragmento hacia la ruta de éxito.
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/app#sesion=") {
		t.Fatalf("destino inesperado: %q", loc)
	}
	crudo, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(loc, "/app#sesion="))
	if err != nil {
		t.Fatalf("fragmento ilegible: %v", err)
	}
	var tok tokenSesion
	if err := json.Unmarshal(crudo, &tok); err != nil {
		t.Fatalf("token ilegible: %v", err)
	}
	if tok.Sujeto != "juez.azul@tribunal" {
		t.Fatalf("sujeto = %q", tok.Sujeto)
	}
	// La credencial emitida es la MISMA sesión HMAC del sistema: verifica.
	firma, _ := hex.DecodeString(tok.Firma)
	if err := srv.autenticador.Verificar(sesion.TokenSesion{Sujeto: tok.Sujeto, Nonce: tok.Nonce, Expira: tok.Expira, Firma: firma}); err != nil {
		t.Fatalf("la sesión emitida no verifica: %v", err)
	}
}

func TestOauthCallbackCuentaFueraDelPadron(t *testing.T) {
	srv, f := gatewayConOIDC(t)
	login := get(t, srv, "/oauth/login")
	destino, _ := url.Parse(login.Header().Get("Location"))
	estado, nonce := destino.Query().Get("state"), destino.Query().Get("nonce")

	// Autenticada por el IdP pero NO está en el Padrón judicial → denegación
	// genérica (autenticación ≠ autorización).
	f.emitiraPara(nonce, "intruso@epn.edu.ec")
	rec := get(t, srv, "/oauth/callback?state="+url.QueryEscape(estado)+"&code=c")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cuenta fuera del padrón = %d; se esperaba 401", rec.Code)
	}
}

func TestOauthCallbackEstadoAjeno(t *testing.T) {
	srv, _ := gatewayConOIDC(t)
	rec := get(t, srv, "/oauth/callback?state=falsificado&code=c")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("estado ajeno = %d; se esperaba 401", rec.Code)
	}
}

func TestOauthDeshabilitadoSinConfiguracion(t *testing.T) {
	srv := nuevoGatewayDePrueba() // sin ConOIDC
	if rec := get(t, srv, "/oauth/login"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("login sin OIDC = %d; se esperaba 503", rec.Code)
	}
	if rec := get(t, srv, "/oauth/callback"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("callback sin OIDC = %d; se esperaba 503", rec.Code)
	}
}

func TestRutaExitoInvalidaCaeARaiz(t *testing.T) {
	f := nuevoIdpFalso(t)
	auth, err := oidc.NuevoAutenticador(t.Context(), oidc.Config{
		Emisor: f.srv.URL, ClientID: "cliente-prueba", ClientSecret: "s", RedirectURL: "https://x/cb",
	})
	if err != nil {
		t.Fatalf("autenticador: %v", err)
	}
	srv := nuevoGatewayDePrueba().ConOIDC(auth, "https://malicioso.example/phishing")
	if srv.oidcRutaExito != "/" {
		t.Fatalf("una ruta de éxito absoluta debe caer a '/'; quedó %q", srv.oidcRutaExito)
	}
	srv2 := nuevoGatewayDePrueba().ConOIDC(auth, "//malicioso.example")
	if srv2.oidcRutaExito != "/" {
		t.Fatalf("'//' debe caer a '/'; quedó %q", srv2.oidcRutaExito)
	}
}
