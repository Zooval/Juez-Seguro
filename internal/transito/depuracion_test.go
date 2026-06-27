package transito

import (
	"net/http"
	"testing"
)

func TestEsSensibleReconoceMetadatosDeRedYNavegador(t *testing.T) {
	sensibles := []string{
		"X-Forwarded-For", "x-real-ip", "Forwarded", "Via", "CF-Connecting-IP",
		"User-Agent", "Referer", "Sec-CH-UA-Platform", "Accept-Language", "DNT",
	}
	for _, h := range sensibles {
		if !EsSensible(h) {
			t.Errorf("%q debería considerarse metadato sensible", h)
		}
	}

	funcionales := []string{"Content-Type", "Content-Length", "Authorization", "Accept"}
	for _, h := range funcionales {
		if EsSensible(h) {
			t.Errorf("%q es un encabezado funcional, no debería depurarse", h)
		}
	}
}

func TestDepurarEliminaSensiblesYConservaFuncionales(t *testing.T) {
	h := http.Header{}
	h.Set("X-Forwarded-For", "203.0.113.9")
	h.Set("User-Agent", "EvilBrowser/9")
	h.Set("Sec-CH-UA-Platform", "Windows")
	h.Set("Content-Type", "application/json")

	removidos := Depurar(h)

	if len(removidos) != 3 {
		t.Fatalf("se esperaban 3 encabezados removidos, fueron %d: %v", len(removidos), removidos)
	}
	for _, sensible := range []string{"X-Forwarded-For", "User-Agent", "Sec-CH-UA-Platform"} {
		if h.Get(sensible) != "" {
			t.Errorf("%q no se eliminó", sensible)
		}
	}
	if h.Get("Content-Type") != "application/json" {
		t.Error("Content-Type (funcional) no debió eliminarse")
	}
}

func TestDepurarEsIdempotente(t *testing.T) {
	h := http.Header{}
	h.Set("X-Real-IP", "10.0.0.5")
	h.Set("Accept", "application/json")

	if got := Depurar(h); len(got) != 1 {
		t.Fatalf("la primera depuración debió remover 1, removió %d", len(got))
	}
	if got := Depurar(h); len(got) != 0 {
		t.Fatalf("una segunda depuración no debería remover nada, removió %d", len(got))
	}
	if h.Get("Accept") == "" {
		t.Error("no debió tocar encabezados funcionales")
	}
}
