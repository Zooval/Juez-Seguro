//go:build integration

// Prueba de integración de SEC-12: requiere el stack de docker-compose (la base
// de FALLOS con mTLS) y los certificados de desarrollo. No corre en el CI
// estándar; se ejecuta con:
//
//	go test -tags integration ./internal/persistencia/
package persistencia

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/domain"
)

const cadenaConexionFallos = "host=localhost port=5433 dbname=fallos user=fallos_admin password=dev_fallos_admin_cambiar " +
	"sslmode=verify-full " +
	"sslrootcert=../../infra-ops/certs/ca.crt " +
	"sslcert=../../infra-ops/certs/client/client.crt " +
	"sslkey=../../infra-ops/certs/client/client.key"

func conectar(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), cadenaConexionFallos)
	if err != nil {
		t.Fatalf("conectando a PostgreSQL por mTLS: %v", err)
	}
	return pool
}

// aplicarMigracion ejecuta la migración 0001, quitando las metacomandos de psql
// (líneas que comienzan con '\') que pgx no interpreta.
func aplicarMigracion(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	bruto, err := os.ReadFile("../../infra-ops/postgres/migrations/0001_fallos.sql")
	if err != nil {
		t.Fatalf("leyendo migración: %v", err)
	}
	var lineas []string
	for _, l := range strings.Split(string(bruto), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "\\") {
			continue
		}
		lineas = append(lineas, l)
	}
	if _, err := pool.Exec(context.Background(), strings.Join(lineas, "\n")); err != nil {
		t.Fatalf("aplicando migración: %v", err)
	}
}

func TestPersistenciaAnonimaRoundTrip(t *testing.T) {
	pool := conectar(t)
	defer pool.Close()
	aplicarMigracion(t, pool)

	repo := NuevoRepositorioPostgres(pool)
	f := domain.Fallo{
		ID:               "test-" + time.Now().Format("150405.000000"),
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

// TestEsquemaSinColumnasDeIdentidad es la prueba fuerte de SEC-12 a nivel de base
// de datos: inspecciona las columnas reales de la tabla y verifica que ninguna
// pueda contener identidad del juez emisor.
func TestEsquemaSinColumnasDeIdentidad(t *testing.T) {
	pool := conectar(t)
	defer pool.Close()
	aplicarMigracion(t, pool)

	filas, err := pool.Query(context.Background(),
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
