package persistencia

import (
	"context"
	"testing"
	"time"

	"juezseguro/core/internal/domain"
)

func sembrarLedger(t *testing.T, repo *RepositorioMemoria, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		f := domain.Fallo{
			ID:               string(rune('a'+i-1)) + "-fallo",
			DocumentoCifrado: []byte("documento-" + string(rune('0'+i))),
			PruebaFirmaGrupo: []byte("firma-" + string(rune('0'+i))),
		}
		if err := repo.Guardar(context.Background(), f); err != nil {
			t.Fatalf("sembrando fallo %d: %v", i, err)
		}
	}
}

func TestVerificarIntegridadTodoIntegro(t *testing.T) {
	repo := NuevoRepositorioMemoria(func() time.Time { return time.Unix(1700000000, 0).UTC() })
	sembrarLedger(t, repo, 3)

	rep, err := repo.VerificarIntegridad(context.Background())
	if err != nil {
		t.Fatalf("VerificarIntegridad: %v", err)
	}
	if !rep.Integro() {
		t.Fatalf("se esperaba íntegro; comprometidos=%v cadena=%v", rep.Comprometidos, rep.CadenaIntegra)
	}
	if rep.Revisados != 3 {
		t.Fatalf("revisados = %d; se esperaba 3", rep.Revisados)
	}
}

// TestVerificarIntegridadDetectaDocumentoAlterado es la prueba clave de SEC-22:
// se altera SOLO el documento almacenado (no su hash). Como la cadena del ledger
// se encadena por hash (SEC-24), esta manipulación NO rompe la cadena; pero la
// verificación de integridad la detecta al recalcular el hash del documento.
func TestVerificarIntegridadDetectaDocumentoAlterado(t *testing.T) {
	repo := NuevoRepositorioMemoria(func() time.Time { return time.Unix(1700000000, 0).UTC() })
	sembrarLedger(t, repo, 3)

	// Un DBA altera los bytes del documento de un fallo, dejando intacto su hash.
	victima := repo.orden[1]
	fa := repo.fallos[victima]
	fa.DocumentoCifrado = []byte("documento-adulterado")
	repo.fallos[victima] = fa

	rep, err := repo.VerificarIntegridad(context.Background())
	if err != nil {
		t.Fatalf("VerificarIntegridad: %v", err)
	}
	if rep.Integro() {
		t.Fatal("la alteración del documento debió marcarse como comprometida")
	}
	if len(rep.Comprometidos) != 1 || rep.Comprometidos[0].ID != victima {
		t.Fatalf("comprometidos = %v; se esperaba solo %q", rep.Comprometidos, victima)
	}
	// La cadena sigue íntegra: SEC-24 por sí solo NO habría detectado esto.
	if !rep.CadenaIntegra {
		t.Fatal("la cadena no debería romperse por una alteración solo del documento")
	}
	if err := repo.VerificarLedger(context.Background()); err != nil {
		t.Fatalf("SEC-24 no debería fallar ante alteración solo del documento: %v", err)
	}
}
