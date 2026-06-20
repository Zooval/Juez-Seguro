package persistencia

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUUIDv7RoundTripExacto(t *testing.T) {
	ms := int64(1645557742000) // 2022-02-22T19:22:22Z
	id, err := uuidv7DesdeMs(ms)
	if err != nil {
		t.Fatalf("generando: %v", err)
	}
	got, err := TimestampDeUUIDv7(id)
	if err != nil {
		t.Fatalf("extrayendo: %v", err)
	}
	if !got.Equal(time.UnixMilli(ms).UTC()) {
		t.Fatalf("timestamp esperado %v, fue %v", time.UnixMilli(ms).UTC(), got)
	}
}

func TestGenerarUUIDv7EsVersion7(t *testing.T) {
	id, err := GenerarUUIDv7()
	if err != nil {
		t.Fatalf("generando: %v", err)
	}
	// El dígito de versión es el primero del 3er grupo.
	grupos := strings.Split(id, "-")
	if len(grupos) != 5 || grupos[2][0] != '7' {
		t.Fatalf("UUID no es v7: %q", id)
	}
	ts, err := TimestampDeUUIDv7(id)
	if err != nil {
		t.Fatalf("extrayendo: %v", err)
	}
	if time.Since(ts) > 5*time.Second || time.Since(ts) < -5*time.Second {
		t.Fatalf("la marca debería ser ~ahora, fue %v", ts)
	}
}

func TestTimestampRechazaNoV7(t *testing.T) {
	// UUIDv4 (versión 4).
	if _, err := TimestampDeUUIDv7("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"); !errors.Is(err, ErrNoEsUUIDv7) {
		t.Fatalf("se esperaba ErrNoEsUUIDv7, se obtuvo %v", err)
	}
}

func TestTimestampRechazaUUIDInvalido(t *testing.T) {
	if _, err := TimestampDeUUIDv7("no-es-un-uuid"); !errors.Is(err, ErrUUIDInvalido) {
		t.Fatalf("se esperaba ErrUUIDInvalido, se obtuvo %v", err)
	}
}

func TestSelloConsistente(t *testing.T) {
	ms := time.Now().UnixMilli()
	id, _ := uuidv7DesdeMs(ms)
	creadoEn := time.UnixMilli(ms).UTC()
	if err := VerificarSelloTemporal(id, creadoEn, time.Second); err != nil {
		t.Fatalf("un sello consistente no debería fallar: %v", err)
	}
}

// TestSelloDetectaRelojManipulado cubre el criterio 2 de RF-23: si la marca
// almacenada (proveniente del reloj del servidor) difiere del sello inmutable del
// UUIDv7, se detecta. La marca de referencia sigue siendo la del UUIDv7.
func TestSelloDetectaRelojManipulado(t *testing.T) {
	ms := time.Now().UnixMilli()
	id, _ := uuidv7DesdeMs(ms)
	selloOriginal, _ := TimestampDeUUIDv7(id)

	// El reloj del servidor fue adelantado 1 hora al consolidar creado_en.
	creadoEnManipulado := time.UnixMilli(ms).UTC().Add(time.Hour)
	if err := VerificarSelloTemporal(id, creadoEnManipulado, 10*time.Minute); !errors.Is(err, ErrSelloInconsistente) {
		t.Fatalf("se esperaba ErrSelloInconsistente, se obtuvo %v", err)
	}

	// La marca original (UUIDv7) no cambió pese a la manipulación del reloj.
	if nuevo, _ := TimestampDeUUIDv7(id); !nuevo.Equal(selloOriginal) {
		t.Fatal("el sello del UUIDv7 no debería cambiar")
	}
}
