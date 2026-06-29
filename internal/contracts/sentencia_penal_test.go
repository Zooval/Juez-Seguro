package contracts

import (
	"errors"
	"testing"
	"time"
)

func sentenciaCulpable() SentenciaPenal {
	return SentenciaPenal{
		NumeroExpediente: "2026-00042",
		Fecha:            time.Date(2026, 6, 29, 10, 0, 0, 0, time.UTC),
		Veredicto:        VeredictoCulpable,
		Considerandos:    "Probada la materialidad y la responsabilidad del procesado.",
		NormasAplicadas:  []string{"COIP art. 189"},
		Pena:             &Pena{Tipo: PenaPrivativaLibertad, DuracionMeses: 36},
	}
}

func TestSentenciaPenalValidar(t *testing.T) {
	casos := []struct {
		nombre    string
		modificar func(s *SentenciaPenal)
		esperar   error
	}{
		{"culpable válida", func(*SentenciaPenal) {}, nil},
		{"absuelto válida", func(s *SentenciaPenal) {
			s.Veredicto = VeredictoAbsuelto
			s.Pena = nil
			s.MotivoAbsolucion = "Duda razonable."
		}, nil},
		{"sin expediente", func(s *SentenciaPenal) { s.NumeroExpediente = "  " }, ErrSentenciaSinExpediente},
		{"sin considerandos", func(s *SentenciaPenal) { s.Considerandos = "" }, ErrSentenciaSinConsiderandos},
		{"veredicto inválido", func(s *SentenciaPenal) { s.Veredicto = "tal vez"; s.Pena = nil }, ErrVeredictoInvalido},
		{"condena sin pena", func(s *SentenciaPenal) { s.Pena = nil }, ErrCondenaSinPena},
		{"privativa sin duración", func(s *SentenciaPenal) { s.Pena = &Pena{Tipo: PenaPrivativaLibertad} }, ErrPenaPrivativaSinDuracion},
		{"multa sin monto", func(s *SentenciaPenal) { s.Pena = &Pena{Tipo: PenaMulta} }, ErrPenaMultaSinMonto},
		{"tipo de pena inválido", func(s *SentenciaPenal) { s.Pena = &Pena{Tipo: "destierro"} }, ErrTipoPenaInvalido},
		{"absolución con pena", func(s *SentenciaPenal) { s.Veredicto = VeredictoAbsuelto; s.MotivoAbsolucion = "x" }, ErrAbsolucionConPena},
		{"absolución sin motivo", func(s *SentenciaPenal) { s.Veredicto = VeredictoAbsuelto; s.Pena = nil }, ErrAbsolucionSinMotivo},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			s := sentenciaCulpable()
			c.modificar(&s)
			if err := s.Validar(); !errors.Is(err, c.esperar) {
				t.Fatalf("Validar() = %v; se esperaba %v", err, c.esperar)
			}
		})
	}
}

func TestSentenciaPenalRoundTrip(t *testing.T) {
	original := sentenciaCulpable()
	datos, err := original.Serializar()
	if err != nil {
		t.Fatalf("Serializar() falló: %v", err)
	}
	rec, err := DeserializarSentenciaPenal(datos)
	if err != nil {
		t.Fatalf("Deserializar() falló: %v", err)
	}
	if rec.NumeroExpediente != original.NumeroExpediente || rec.Veredicto != original.Veredicto || rec.Pena == nil || rec.Pena.DuracionMeses != 36 {
		t.Fatalf("round-trip alteró la sentencia: %+v", rec)
	}
	if err := rec.Validar(); err != nil {
		t.Fatalf("la sentencia recuperada no validó: %v", err)
	}
}

// La sentencia no debe exponer la identidad del juez (anonimato por diseño).
func TestSentenciaPenalNoExponeAlJuez(t *testing.T) {
	datos, err := sentenciaCulpable().Serializar()
	if err != nil {
		t.Fatalf("Serializar() falló: %v", err)
	}
	for _, prohibido := range []string{"juez", "magistrado", "firmante"} {
		if containsFold(string(datos), prohibido) {
			t.Fatalf("la sentencia no debe contener %q: %s", prohibido, datos)
		}
	}
}

func containsFold(s, sub string) bool {
	s, sub = toLower(s), toLower(sub)
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
