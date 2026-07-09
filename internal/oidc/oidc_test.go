package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// idpFalso simula el proveedor OIDC (Entra ID) completo: documento de
// descubrimiento, JWKS y endpoint de token que emite ID tokens RS256 firmados
// con una clave RSA de prueba. Así el flujo se valida de punta a punta sin red.
type idpFalso struct {
	srv    *httptest.Server
	clave  *rsa.PrivateKey
	claims map[string]any // claims del próximo id_token (el test los ajusta)
}

func nuevoIdpFalso(t *testing.T) *idpFalso {
	t.Helper()
	clave, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generando clave RSA: %v", err)
	}
	f := &idpFalso{clave: clave, claims: map[string]any{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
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
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "acceso-falso",
			"token_type":   "Bearer",
			"id_token":     f.firmarIDToken(t),
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// firmarIDToken emite un JWT RS256 con los claims configurados. Construir el JWT
// a mano AQUÍ es simular al IdP en pruebas; la validación del lado del sistema
// la hace go-oidc (ninguna criptografía casera en producción).
func (f *idpFalso) firmarIDToken(t *testing.T) string {
	t.Helper()
	cabecera := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"clave-prueba"}`))
	cuerpoJSON, err := json.Marshal(f.claims)
	if err != nil {
		t.Fatalf("serializando claims: %v", err)
	}
	cuerpo := base64.RawURLEncoding.EncodeToString(cuerpoJSON)
	suma := sha256.Sum256([]byte(cabecera + "." + cuerpo))
	firma, err := rsa.SignPKCS1v15(rand.Reader, f.clave, crypto.SHA256, suma[:])
	if err != nil {
		t.Fatalf("firmando JWT de prueba: %v", err)
	}
	return cabecera + "." + cuerpo + "." + base64.RawURLEncoding.EncodeToString(firma)
}

// claimsValidos arma los claims correctos para el autenticador dado.
func (f *idpFalso) claimsValidos(nonce, correo string) {
	f.claims = map[string]any{
		"iss":   f.srv.URL,
		"aud":   "cliente-prueba",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
		"iat":   time.Now().Unix(),
		"nonce": nonce,
		"email": correo,
	}
}

func nuevoAutenticadorDePrueba(t *testing.T, f *idpFalso) *Autenticador {
	t.Helper()
	a, err := NuevoAutenticador(context.Background(), Config{
		Emisor:       f.srv.URL,
		ClientID:     "cliente-prueba",
		ClientSecret: "secreto-prueba",
		RedirectURL:  "https://juez.example/api/oauth/callback",
	})
	if err != nil {
		t.Fatalf("NuevoAutenticador: %v", err)
	}
	return a
}

// nonceDe extrae el nonce de la URL de autorización generada.
func nonceDe(t *testing.T, s Solicitud) string {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatalf("URL de autorización inválida: %v", err)
	}
	return u.Query().Get("nonce")
}

func TestFlujoCompletoEntregaCorreo(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)

	sol, err := a.IniciarLogin()
	if err != nil {
		t.Fatalf("IniciarLogin: %v", err)
	}
	// La URL de autorización lleva PKCE S256, estado y nonce.
	u, _ := url.Parse(sol.URL)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatal("la URL de autorización debe llevar PKCE S256")
	}
	if q.Get("state") != sol.Estado || q.Get("nonce") == "" {
		t.Fatal("la URL debe llevar estado y nonce")
	}
	// Selector de cuenta obligatorio: sin él, la sesión previa del IdP
	// re-ingresa sola con la última cuenta y no se puede cambiar de usuario.
	if q.Get("prompt") != "select_account" {
		t.Fatal("la URL debe exigir el selector de cuenta (prompt=select_account)")
	}

	f.claimsValidos(nonceDe(t, sol), "M.Andrade@EPN.edu.ec")
	ident, err := a.Completar(context.Background(), sol.Estado, "codigo-falso")
	if err != nil {
		t.Fatalf("Completar: %v", err)
	}
	// El correo llega normalizado a minúsculas.
	if ident.Correo != "m.andrade@epn.edu.ec" {
		t.Fatalf("correo = %q", ident.Correo)
	}
}

func TestPreferredUsernameComoRespaldo(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)
	sol, _ := a.IniciarLogin()

	f.claimsValidos(nonceDe(t, sol), "")
	delete(f.claims, "email")
	f.claims["preferred_username"] = "j.torres@epn.edu.ec"

	ident, err := a.Completar(context.Background(), sol.Estado, "codigo")
	if err != nil {
		t.Fatalf("Completar con preferred_username: %v", err)
	}
	if ident.Correo != "j.torres@epn.edu.ec" {
		t.Fatalf("correo = %q", ident.Correo)
	}
}

func TestEstadoDesconocidoYUsoUnico(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)

	if _, err := a.Completar(context.Background(), "estado-inventado", "c"); !errors.Is(err, ErrEstadoDesconocido) {
		t.Fatalf("estado inventado: err = %v", err)
	}

	sol, _ := a.IniciarLogin()
	f.claimsValidos(nonceDe(t, sol), "m.andrade@epn.edu.ec")
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); err != nil {
		t.Fatalf("primer uso debió funcionar: %v", err)
	}
	// El estado es de un solo uso: repetirlo (replay del callback) falla.
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); !errors.Is(err, ErrEstadoDesconocido) {
		t.Fatalf("replay del estado: err = %v", err)
	}
}

func TestNonceIncorrectoSeRechaza(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)
	sol, _ := a.IniciarLogin()

	f.claimsValidos("nonce-robado-de-otra-sesion", "m.andrade@epn.edu.ec")
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); !errors.Is(err, ErrTokenInvalido) {
		t.Fatalf("nonce ajeno: err = %v", err)
	}
}

func TestAudienciaAjenaSeRechaza(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)
	sol, _ := a.IniciarLogin()

	f.claimsValidos(nonceDe(t, sol), "m.andrade@epn.edu.ec")
	f.claims["aud"] = "otra-aplicacion" // token legítimo pero emitido para otro cliente
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); !errors.Is(err, ErrTokenInvalido) {
		t.Fatalf("audiencia ajena: err = %v", err)
	}
}

func TestTokenExpiradoSeRechaza(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)
	sol, _ := a.IniciarLogin()

	f.claimsValidos(nonceDe(t, sol), "m.andrade@epn.edu.ec")
	f.claims["exp"] = time.Now().Add(-1 * time.Minute).Unix()
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); !errors.Is(err, ErrTokenInvalido) {
		t.Fatalf("token expirado: err = %v", err)
	}
}

func TestSolicitudCaducadaSeRechaza(t *testing.T) {
	f := nuevoIdpFalso(t)
	a := nuevoAutenticadorDePrueba(t, f)
	sol, _ := a.IniciarLogin()

	// El usuario tardó más que la vida de la solicitud.
	a.reloj = func() time.Time { return time.Now().Add(vidaSolicitud + time.Minute) }
	f.claimsValidos(nonceDe(t, sol), "m.andrade@epn.edu.ec")
	if _, err := a.Completar(context.Background(), sol.Estado, "c"); !errors.Is(err, ErrEstadoDesconocido) {
		t.Fatalf("solicitud caducada: err = %v", err)
	}
}
