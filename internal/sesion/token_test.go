package sesion

import (
	"errors"
	"testing"
)

// registroFalso simula el KV de nonces de un solo uso.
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

func TestTokenValidoSeAcepta(t *testing.T) {
	a, sink := nuevoAutenticadorDePrueba()
	tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-aaaa", Firma: a.Firmar("juez.azul", "018f-7-aaaa")}

	if err := a.Verificar(tok); err != nil {
		t.Fatalf("un token válido y nuevo no debería rechazarse: %v", err)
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
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			a, sink := nuevoAutenticadorDePrueba()
			tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-bbbb", Firma: a.Firmar("juez.azul", "018f-7-bbbb")}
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

func TestReutilizacionCierraSesionYRegistra(t *testing.T) {
	a, sink := nuevoAutenticadorDePrueba()
	tok := TokenSesion{Sujeto: "juez.azul", Nonce: "018f-7-cccc", Firma: a.Firmar("juez.azul", "018f-7-cccc")}

	if err := a.Verificar(tok); err != nil {
		t.Fatalf("el primer uso debería aceptarse: %v", err)
	}
	// Segundo uso del MISMO token (credencial copiada).
	if err := a.Verificar(tok); !errors.Is(err, ErrReutilizacion) {
		t.Fatalf("se esperaba ErrReutilizacion en el replay, se obtuvo %v", err)
	}
	if len(sink.eventos) != 1 || sink.eventos[0] != EventoReutilizacion {
		t.Fatalf("debió registrarse %q, se registró %v", EventoReutilizacion, sink.eventos)
	}
}

func TestTokenIncompleto(t *testing.T) {
	a, _ := nuevoAutenticadorDePrueba()
	if err := a.Verificar(TokenSesion{Sujeto: "x", Nonce: "y"}); !errors.Is(err, ErrTokenIncompleto) {
		t.Fatalf("se esperaba ErrTokenIncompleto, se obtuvo %v", err)
	}
}
