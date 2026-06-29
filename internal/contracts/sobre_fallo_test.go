package contracts

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func sobreValido(ahora time.Time) SobreFallo {
	return SobreFallo{
		Nonce:                "018f9b3e-0000-7000-8000-000000000000",
		EmitidoEn:            ahora,
		DocumentoCifrado:     []byte{0x01, 0x02},
		FirmaGrupo:           []byte{0x03, 0x04},
		ClavePublicaTribunal: []byte{0x05, 0x06},
	}
}

func TestSobreFalloValidar(t *testing.T) {
	ahora := time.Date(2026, 6, 13, 12, 0, 0, 0, time.UTC)

	casos := []struct {
		nombre    string
		modificar func(s *SobreFallo)
		esperar   error
	}{
		{nombre: "sobre válido", modificar: func(*SobreFallo) {}, esperar: nil},
		{nombre: "sin nonce", modificar: func(s *SobreFallo) { s.Nonce = "" }, esperar: ErrSobreSinNonce},
		{nombre: "sin documento", modificar: func(s *SobreFallo) { s.DocumentoCifrado = nil }, esperar: ErrSobreSinDocumento},
		{nombre: "sin firma", modificar: func(s *SobreFallo) { s.FirmaGrupo = nil }, esperar: ErrSobreSinFirma},
		{nombre: "sin clave", modificar: func(s *SobreFallo) { s.ClavePublicaTribunal = nil }, esperar: ErrSobreSinClave},
		{nombre: "fuera de ventana (futuro)", modificar: func(s *SobreFallo) { s.EmitidoEn = ahora.Add(11 * time.Minute) }, esperar: ErrVentanaExpirada},
		{nombre: "fuera de ventana (pasado)", modificar: func(s *SobreFallo) { s.EmitidoEn = ahora.Add(-11 * time.Minute) }, esperar: ErrVentanaExpirada},
		{nombre: "borde de ventana", modificar: func(s *SobreFallo) { s.EmitidoEn = ahora.Add(-VentanaAntiReplay) }, esperar: nil},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			s := sobreValido(ahora)
			c.modificar(&s)
			if err := s.Validar(ahora); !errors.Is(err, c.esperar) {
				t.Fatalf("Validar() = %v; se esperaba %v", err, c.esperar)
			}
		})
	}
}

func TestSobreFalloRoundTrip(t *testing.T) {
	ahora := time.Date(2026, 6, 13, 12, 0, 0, 0, time.UTC)
	original := sobreValido(ahora)

	datos, err := original.Serializar()
	if err != nil {
		t.Fatalf("Serializar() devolvió error: %v", err)
	}

	recuperado, err := DeserializarSobreFallo(datos)
	if err != nil {
		t.Fatalf("DeserializarSobreFallo() devolvió error: %v", err)
	}

	if recuperado.Nonce != original.Nonce || !recuperado.EmitidoEn.Equal(original.EmitidoEn) {
		t.Fatalf("round-trip alteró el sobre: %+v vs %+v", recuperado, original)
	}
	if err := recuperado.Validar(ahora); err != nil {
		t.Fatalf("el sobre recuperado no validó: %v", err)
	}
}

// SEC-15: el campo opcional cifrado_identidad va y vuelve íntegro y NO altera
// la validación estructural (no es requerido); cuando está vacío se omite del
// JSON, conservando la compatibilidad con sobres previos.
func TestSobreFalloCifradoIdentidadOpcional(t *testing.T) {
	ahora := time.Date(2026, 6, 13, 12, 0, 0, 0, time.UTC)

	// Sin el campo: el JSON no debe incluir la clave (omitempty) y sigue válido.
	sinCampo, err := sobreValido(ahora).Serializar()
	if err != nil {
		t.Fatalf("Serializar() devolvió error: %v", err)
	}
	if len(sinCampo) == 0 || bytes.Contains(sinCampo, []byte("cifrado_identidad")) {
		t.Fatalf("un sobre sin identidad cifrada no debe emitir el campo: %s", sinCampo)
	}

	// Con el campo: round-trip íntegro y validación correcta (sigue siendo opcional).
	conCampo := sobreValido(ahora)
	conCampo.CifradoIdentidad = []byte{0xAA, 0xBB, 0xCC}
	datos, err := conCampo.Serializar()
	if err != nil {
		t.Fatalf("Serializar() devolvió error: %v", err)
	}
	recuperado, err := DeserializarSobreFallo(datos)
	if err != nil {
		t.Fatalf("DeserializarSobreFallo() devolvió error: %v", err)
	}
	if string(recuperado.CifradoIdentidad) != string(conCampo.CifradoIdentidad) {
		t.Fatalf("el round-trip alteró cifrado_identidad: %v vs %v", recuperado.CifradoIdentidad, conCampo.CifradoIdentidad)
	}
	if err := recuperado.Validar(ahora); err != nil {
		t.Fatalf("el campo opcional no debe afectar la validación: %v", err)
	}
}

func TestDeserializarSobreFalloJSONInvalido(t *testing.T) {
	if _, err := DeserializarSobreFallo([]byte("{ no es json ")); err == nil {
		t.Fatal("se esperaba error al deserializar JSON inválido, se obtuvo nil")
	}
}
