package sesion

import (
	"errors"
	"testing"
	"time"
)

// registroFalso simula el KV de nonces de un solo uso (reservado para actos).
type registroFalso struct {
	vistos map[string]bool
}

func (r *registroFalso) RegistrarSiEsNuevo(nonce string) bool {
	if r.vistos == nil {
		r.vistos = make(map[string]bool)
	}
	if r.vistos[nonce] {
		return false
	}
	r.vistos[nonce] = true
	return true
}

// sinkFalso captura los eventos registrados.
type sinkFalso struct {
	eventos []string
}

func (s *sinkFalso) RegistrarEvento(evento, _ string) {
	s.eventos = append(s.eventos, evento)
}

func nuevoAutenticadorDePrueba() (*Autenticador, *sinkFalso) {
	sink := &sinkFalso{}
	a := NuevoAutenticador([]byte("clave-secreta-del-servidor"), &registroFalso{}, sink)
	return a, sink
}

func futuro() int64 { return time.Now().Add(TTLSesion).Unix() }

func TestTokenValidoSeAcepta(t *testing.T) {
	a, sink := nuevoAutenticadorDePrueba()
	exp := futuro()
	tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-aaaa", Expira: exp, Firma: a.Firmar("juez.azul", "018f-7-aaaa", exp)}

	if err := a.Verificar(tok); err != nil {
		t.Fatalf("un token válido y vigente no debería rechazarse: %v", err)
	}
	if len(sink.eventos) != 0 {
		t.Fatalf("no debería registrarse ningún evento para un token válido, hubo %v", sink.eventos)
	}
}

func TestTokenAlteradoSeRechazaYRegistra(t *testing.T) {
	casos := []struct {
		nombre  string
		alterar func(t *TokenSesion)
	}{
		{"firma alterada", func(t *TokenSesion) { t.Firma[0] ^= 0xFF }},
		{"sujeto alterado tras firmar", func(t *TokenSesion) { t.Sujeto = "juez.rojo" }},
		{"nonce alterado tras firmar", func(t *TokenSesion) { t.Nonce = "otro-nonce" }},
		{"expiración extendida tras firmar", func(t *TokenSesion) { t.Expira += 100000 }},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			a, sink := nuevoAutenticadorDePrueba()
			exp := futuro()
			tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-bbbb", Expira: exp, Firma: a.Firmar("juez.azul", "018f-7-bbbb", exp)}
			c.alterar(&tok)

			if err := a.Verificar(tok); !errors.Is(err, ErrTokenAlterado) {
				t.Fatalf("se esperaba ErrTokenAlterado, se obtuvo %v", err)
			}
			if len(sink.eventos) != 1 || sink.eventos[0] != EventoTokenAlterado {
				t.Fatalf("debió registrarse %q, se registró %v", EventoTokenAlterado, sink.eventos)
			}
		})
	}
}

func TestTokenReutilizableDentroDeLaVentana(t *testing.T) {
	a, sink := nuevoAutenticadorDePrueba()
	exp := futuro()
	tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-cccc", Expira: exp, Firma: a.Firmar("juez.azul", "018f-7-cccc", exp)}

	// La sesión web reutiliza el mismo token en varias peticiones: debe aceptarse
	// repetidamente mientras no expire.
	for i := 0; i < 3; i++ {
		if err := a.Verificar(tok); err != nil {
			t.Fatalf("uso %d del token vigente debería aceptarse: %v", i, err)
		}
	}
	if len(sink.eventos) != 0 {
		t.Fatalf("no debería haber eventos por reutilización legítima: %v", sink.eventos)
	}
}

func TestTokenExpiradoSeRechazaYRegistra(t *testing.T) {
	a, sink := nuevoAutenticadorDePrueba()
	exp := time.Now().Add(-time.Minute).Unix() // ya venció
	tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-dddd", Expira: exp, Firma: a.Firmar("juez.azul", "018f-7-dddd", exp)}

	if err := a.Verificar(tok); !errors.Is(err, ErrExpirada) {
		t.Fatalf("se esperaba ErrExpirada, se obtuvo %v", err)
	}
	if len(sink.eventos) != 1 || sink.eventos[0] != EventoSesionExpirada {
		t.Fatalf("debió registrarse %q, se registró %v", EventoSesionExpirada, sink.eventos)
	}
}

func TestTokenIncompleto(t *testing.T) {
	a, _ := nuevoAutenticadorDePrueba()
	// Falta la expiración: incompleto.
	if err := a.Verificar(TokenSesion{Sujeto: "x", Nonce: "y", Firma: []byte{1}}); !errors.Is(err, ErrTokenIncompleto) {
		t.Fatalf("se esperaba ErrTokenIncompleto, se obtuvo %v", err)
	}
}
