//go:build integration

// Pruebas de integración de SEC-18 (registro de auditoría aislado): requieren el
// stack de docker-compose (base de AUDITORÍA con mTLS, instancia separada de la
// de fallos) y los certificados de desarrollo. No corren en el CI estándar; se
// ejecutan con:
//
//	go test -tags integration ./internal/persistencia/ -run Auditoria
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

// La base de auditoría usa certificados y credenciales PROPIOS, distintos de los
// de fallos (regla §2: ningún usuario ni contraseña compartidos). Escucha en el
// puerto 5434 del host (ver infra-ops/docker-compose.yml).
const cadenaAuditoriaAdmin = "host=localhost port=5434 dbname=auditoria user=auditoria_admin password=dev_auditoria_admin_cambiar " + tls
const cadenaAuditoriaApp = "host=localhost port=5434 dbname=auditoria user=auditoria_app password=dev_auditoria_app_cambiar " + tls

var migracionesAuditoria = []string{
	"../../infra-ops/postgres/migrations/0003_auditoria.sql",
}

func aplicarMigracionesAuditoria(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	for _, archivo := range migracionesAuditoria {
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

func registroIntegracion() domain.RegistroAuditoria {
	var hash [32]byte
	hash[0] = 0xCD
	return domain.RegistroAuditoria{
		OcurridoEn:       time.Now().UTC(),
		HashDocumento:    hash,
		Resultado:        domain.ValidacionAceptada,
		PseudonimoEmisor: domain.PseudonimoDesdeClave([]byte("clave-de-grupo-demo")),
	}
}

func TestAuditoriaRoundTrip(t *testing.T) {
	admin := conectarComo(t, cadenaAuditoriaAdmin)
	aplicarMigracionesAuditoria(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaAuditoriaApp)
	defer app.Close()

	repo := NuevoRepositorioAuditoriaPostgres(app)
	ref := "audit-rt-" + time.Now().Format("150405.000000")

	if err := repo.Registrar(context.Background(), ref, registroIntegracion()); err != nil {
		t.Fatalf("registrando evento: %v", err)
	}
	// Idempotencia en vivo: una redentrega no duplica ni falla.
	if err := repo.Registrar(context.Background(), ref, registroIntegracion()); err != nil {
		t.Fatalf("la redentrega no debe fallar: %v", err)
	}

	lista, err := repo.Listar(context.Background(), 100)
	if err != nil {
		t.Fatalf("listando eventos: %v", err)
	}
	encontrado := false
	for _, ev := range lista {
		if ev.Referencia == ref {
			encontrado = true
			if ev.Resultado != domain.ValidacionAceptada {
				t.Fatalf("resultado = %q", ev.Resultado)
			}
			if ev.HashDocumento == ([32]byte{}) {
				t.Fatal("no se almacenó el hash del documento")
			}
		}
	}
	if !encontrado {
		t.Fatal("el evento recién insertado no apareció en el listado")
	}
}

// TestAuditoriaRolAppEsAppendOnly es la prueba estrella de SEC-18/21 a nivel de
// privilegios: el rol de aplicación puede insertar y consultar, pero NO puede
// actualizar ni borrar un evento de auditoría.
func TestAuditoriaRolAppEsAppendOnly(t *testing.T) {
	admin := conectarComo(t, cadenaAuditoriaAdmin)
	aplicarMigracionesAuditoria(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaAuditoriaApp)
	defer app.Close()
	ctx := context.Background()

	repo := NuevoRepositorioAuditoriaPostgres(app)
	ref := "audit-ao-" + time.Now().Format("150405.000000")
	if err := repo.Registrar(ctx, ref, registroIntegracion()); err != nil {
		t.Fatalf("el rol app debería poder INSERT: %v", err)
	}

	if _, err := app.Exec(ctx, `UPDATE auditoria.eventos SET resultado = $1 WHERE referencia = $2`, "RECHAZADA", ref); err == nil {
		t.Fatal("el rol app NO debería poder UPDATE (append-only / SEC-21)")
	}
	if _, err := app.Exec(ctx, `DELETE FROM auditoria.eventos WHERE referencia = $1`, ref); err == nil {
		t.Fatal("el rol app NO debería poder DELETE (append-only / SEC-21)")
	}
}

// TestAuditoriaSinColumnasDeIdentidad inspecciona las columnas reales de la tabla
// y verifica que ninguna pueda contener identidad real del emisor (SEC-18).
func TestAuditoriaSinColumnasDeIdentidad(t *testing.T) {
	admin := conectarComo(t, cadenaAuditoriaAdmin)
	aplicarMigracionesAuditoria(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaAuditoriaApp)
	defer app.Close()

	filas, err := app.Query(context.Background(),
		`SELECT column_name FROM information_schema.columns
		 WHERE table_schema = 'auditoria' AND table_name = 'eventos'`)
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
				t.Fatalf("la columna %q podría contener identidad del emisor (viola SEC-18)", columna)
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
