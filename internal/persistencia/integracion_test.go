//go:build integration

// Pruebas de integración de SEC-12 (anonimato) y SEC-24 (ledger): requieren el
// stack de docker-compose (base de FALLOS con mTLS) y los certificados de
// desarrollo. No corren en el CI estándar; se ejecutan con:
//
//	go test -tags integration ./internal/persistencia/
package persistencia

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/domain"
)

const tls = "sslmode=verify-full " +
	"sslrootcert=../../infra-ops/certs/ca.crt " +
	"sslcert=../../infra-ops/certs/client/client.crt " +
	"sslkey=../../infra-ops/certs/client/client.key"

// cadenaAdmin: rol dueño, usado solo para migraciones y para simular un DBA.
const cadenaAdmin = "host=localhost port=5433 dbname=fallos user=fallos_admin password=dev_fallos_admin_cambiar " + tls

// cadenaApp: rol de aplicación de MÍNIMO PRIVILEGIO (SELECT/INSERT), el que usa
// el microservicio en producción — nunca el superusuario.
const cadenaApp = "host=localhost port=5433 dbname=fallos user=fallos_app password=dev_fallos_app_cambiar " + tls

var migraciones = []string{
	"../../infra-ops/postgres/migrations/0001_fallos.sql",
	"../../infra-ops/postgres/migrations/0002_ledger.sql",
}

func conectarComo(t *testing.T, cadena string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), cadena)
	if err != nil {
		t.Fatalf("conectando a PostgreSQL por mTLS: %v", err)
	}
	return pool
}

// aplicarMigraciones ejecuta las migraciones como dueño, quitando las
// metacomandos de psql (líneas que comienzan con '\') que pgx no interpreta.
func aplicarMigraciones(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	for _, archivo := range migraciones {
		bruto, err := os.ReadFile(archivo)
		if err != nil {
			t.Fatalf("leyendo %s: %v", archivo, err)
		}
		var lineas []string
		for _, l := range strings.Split(string(bruto), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "\\") {
				continue
			}
			lineas = append(lineas, l)
		}
		if _, err := admin.Exec(context.Background(), strings.Join(lineas, "\n")); err != nil {
			t.Fatalf("aplicando %s: %v", archivo, err)
		}
	}
}

func TestPersistenciaAnonimaRoundTrip(t *testing.T) {
	admin := conectarComo(t, cadenaAdmin)
	aplicarMigraciones(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaApp)
	defer app.Close()

	repo := NuevoRepositorioPostgres(app)
	f := domain.Fallo{
		ID:               "rt-" + time.Now().Format("150405.000000"),
		DocumentoCifrado: []byte("documento-cifrado-de-prueba"),
		PruebaFirmaGrupo: []byte("prueba-firma-grupo"),
	}

	if err := repo.Guardar(context.Background(), f); err != nil {
		t.Fatalf("guardando fallo: %v", err)
	}
	got, err := repo.ObtenerPorID(context.Background(), f.ID)
	if err != nil {
		t.Fatalf("consultando fallo: %v", err)
	}
	if string(got.DocumentoCifrado) != string(f.DocumentoCifrado) {
		t.Fatalf("round-trip alteró el documento: %q", got.DocumentoCifrado)
	}
	if got.HashDocumento == ([32]byte{}) {
		t.Fatal("no se almacenó el hash de integridad")
	}
}

// TestRolAppRespetaMinimoPrivilegio prueba en vivo el mínimo privilegio: el rol
// de aplicación puede insertar y consultar, pero NO actualizar ni borrar.
func TestRolAppRespetaMinimoPrivilegio(t *testing.T) {
	admin := conectarComo(t, cadenaAdmin)
	aplicarMigraciones(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaApp)
	defer app.Close()
	ctx := context.Background()
	id := "lp-" + time.Now().Format("150405.000000")

	if _, err := app.Exec(ctx,
		`INSERT INTO fallos.fallos (id, documento_cifrado, prueba_firma_grupo, hash_documento, posicion, hash_anterior, hash_bloque)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, []byte("doc"), []byte("prueba"), make([]byte, 32), 999999, make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatalf("el rol app debería poder INSERT: %v", err)
	}
	var n int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM fallos.fallos WHERE id = $1`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("el rol app debería poder SELECT: err=%v n=%d", err, n)
	}
	if _, err := app.Exec(ctx, `UPDATE fallos.fallos SET documento_cifrado = $1 WHERE id = $2`, []byte("x"), id); err == nil {
		t.Fatal("el rol app NO debería poder UPDATE (mínimo privilegio / append-only)")
	}
	if _, err := app.Exec(ctx, `DELETE FROM fallos.fallos WHERE id = $1`, id); err == nil {
		t.Fatal("el rol app NO debería poder DELETE (mínimo privilegio / append-only)")
	}
}

// TestLedgerDetectaAlteracionDeDBA es la prueba estrella de SEC-24: aunque un DBA
// con privilegios de superusuario altere un fallo histórico, la verificación del
// ledger detecta la ruptura de la cadena.
func TestLedgerDetectaAlteracionDeDBA(t *testing.T) {
	ctx := context.Background()
	admin := conectarComo(t, cadenaAdmin)
	defer admin.Close()
	aplicarMigraciones(t, admin)
	if _, err := admin.Exec(ctx, `TRUNCATE fallos.fallos`); err != nil {
		t.Fatalf("limpiando tabla para un ledger determinista: %v", err)
	}

	app := conectarComo(t, cadenaApp)
	defer app.Close()
	repo := NuevoRepositorioPostgres(app)

	for i := 1; i <= 3; i++ {
		f := domain.Fallo{
			ID:               fmt.Sprintf("blk-%d", i),
			DocumentoCifrado: []byte(fmt.Sprintf("doc-%d", i)),
			PruebaFirmaGrupo: []byte(fmt.Sprintf("firma-%d", i)),
		}
		if err := repo.Guardar(ctx, f); err != nil {
			t.Fatalf("guardando bloque %d: %v", i, err)
		}
	}

	if err := repo.VerificarLedger(ctx); err != nil {
		t.Fatalf("la cadena recién creada debería ser válida: %v", err)
	}

	// Un DBA malicioso (superusuario) altera el hash de un fallo histórico.
	if _, err := admin.Exec(ctx,
		`UPDATE fallos.fallos SET hash_documento = $1 WHERE id = $2`,
		bytes.Repeat([]byte{0xAB}, 32), "blk-1"); err != nil {
		t.Fatalf("simulando alteración del DBA: %v", err)
	}

	if err := repo.VerificarLedger(ctx); !errors.Is(err, ErrCadenaRota) {
		t.Fatalf("la alteración del DBA debió romper la cadena; se obtuvo %v", err)
	}
}

// TestIntegridadDetectaDocumentoAlteradoDeDBA es la prueba estrella de SEC-22:
// un DBA (superusuario) altera SOLO los bytes del documento de un fallo histórico,
// sin tocar su hash. Como la cadena se encadena por hash (SEC-24), esa
// manipulación NO rompe la cadena; la verificación periódica de integridad la
// detecta al recalcular el hash del documento y contrastarlo con el original.
func TestIntegridadDetectaDocumentoAlteradoDeDBA(t *testing.T) {
	ctx := context.Background()
	admin := conectarComo(t, cadenaAdmin)
	defer admin.Close()
	aplicarMigraciones(t, admin)
	if _, err := admin.Exec(ctx, `TRUNCATE fallos.fallos`); err != nil {
		t.Fatalf("limpiando tabla: %v", err)
	}

	app := conectarComo(t, cadenaApp)
	defer app.Close()
	repo := NuevoRepositorioPostgres(app)

	for i := 1; i <= 3; i++ {
		f := domain.Fallo{
			ID:               fmt.Sprintf("intg-%d", i),
			DocumentoCifrado: []byte(fmt.Sprintf("documento-%d", i)),
			PruebaFirmaGrupo: []byte(fmt.Sprintf("firma-%d", i)),
		}
		if err := repo.Guardar(ctx, f); err != nil {
			t.Fatalf("guardando %d: %v", i, err)
		}
	}

	if rep, err := repo.VerificarIntegridad(ctx); err != nil || !rep.Integro() {
		t.Fatalf("el ledger recién creado debería estar íntegro: rep=%+v err=%v", rep, err)
	}

	// El DBA altera solo el documento, dejando intacto hash_documento.
	if _, err := admin.Exec(ctx,
		`UPDATE fallos.fallos SET documento_cifrado = $1 WHERE id = $2`,
		[]byte("documento-adulterado"), "intg-2"); err != nil {
		t.Fatalf("simulando alteración del DBA: %v", err)
	}

	rep, err := repo.VerificarIntegridad(ctx)
	if err != nil {
		t.Fatalf("VerificarIntegridad: %v", err)
	}
	if rep.Integro() {
		t.Fatal("la alteración del documento debió marcarse como comprometida (SEC-22)")
	}
	if len(rep.Comprometidos) != 1 || rep.Comprometidos[0].ID != "intg-2" {
		t.Fatalf("comprometidos = %+v; se esperaba solo intg-2", rep.Comprometidos)
	}
	// La cadena sigue íntegra: SEC-24 por sí solo NO detecta este ataque.
	if !rep.CadenaIntegra {
		t.Fatal("la cadena no debería romperse por alterar solo el documento")
	}
	if err := repo.VerificarLedger(ctx); err != nil {
		t.Fatalf("SEC-24 no debería fallar ante alteración solo del documento: %v", err)
	}
}

// TestEsquemaSinColumnasDeIdentidad inspecciona las columnas reales de la tabla
// y verifica que ninguna pueda contener identidad del juez emisor (SEC-12).
func TestEsquemaSinColumnasDeIdentidad(t *testing.T) {
	admin := conectarComo(t, cadenaAdmin)
	aplicarMigraciones(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaApp)
	defer app.Close()

	filas, err := app.Query(context.Background(),
		`SELECT column_name FROM information_schema.columns
		 WHERE table_schema = 'fallos' AND table_name = 'fallos'`)
	if err != nil {
		t.Fatalf("consultando columnas: %v", err)
	}
	defer filas.Close()

	encontradas := 0
	for filas.Next() {
		var columna string
		if err := filas.Scan(&columna); err != nil {
			t.Fatalf("escaneando columna: %v", err)
		}
		encontradas++
		bajo := strings.ToLower(columna)
		for _, termino := range terminosIdentidad {
			if strings.Contains(bajo, termino) {
				t.Fatalf("la columna %q podría contener identidad del emisor (viola SEC-12)", columna)
			}
		}
	}
	if err := filas.Err(); err != nil {
		t.Fatalf("iterando columnas: %v", err)
	}
	if encontradas == 0 {
		t.Fatal("no se encontraron columnas; ¿se aplicó la migración?")
	}
}
