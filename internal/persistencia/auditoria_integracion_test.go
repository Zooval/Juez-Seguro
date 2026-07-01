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
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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
	"../../infra-ops/postgres/migrations/0004_auditoria_inmutable.sql",
	"../../infra-ops/postgres/migrations/0005_auditoria_identidad.sql",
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
		// Excepción sancionada por SEC-19: `cifrado_identidad` guarda la identidad
		// CIFRADA hacia la clave de umbral (criptograma abrible solo por el quórum
		// k-de-n), nunca identidad en claro. Es la única columna con "identidad"
		// permitida; cualquier otra sería una fuga.
		if bajo == "cifrado_identidad" {
			continue
		}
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

// conectarAdminConAlertas abre una conexión con el rol DUEÑO/superusuario
// (el DBA) y engancha un manejador que captura las alertas (RAISE WARNING) que
// emita la base — así el test puede comprobar la «alerta inmediata» de SEC-21.
func conectarAdminConAlertas(t *testing.T) (*pgxpool.Pool, func() []string) {
	t.Helper()
	config, err := pgxpool.ParseConfig(cadenaAuditoriaAdmin)
	if err != nil {
		t.Fatalf("configurando conexión admin: %v", err)
	}
	var mu sync.Mutex
	var alertas []string
	config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, aviso *pgconn.Notice) {
		if aviso.Severity == "WARNING" {
			mu.Lock()
			alertas = append(alertas, aviso.Message)
			mu.Unlock()
		}
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("conectando como admin con captura de alertas: %v", err)
	}
	return pool, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), alertas...)
	}
}

// TestAuditoriaTriggerRechazaModificacionDeUnDBA es la prueba estrella de SEC-21:
// aunque el DBA tenga privilegios plenos (dueño/superusuario), los triggers de la
// base rechazan UPDATE y DELETE sobre el registro de auditoría y emiten una
// alerta inmediata; el evento original permanece intacto.
func TestAuditoriaTriggerRechazaModificacionDeUnDBA(t *testing.T) {
	admin, alertas := conectarAdminConAlertas(t)
	defer admin.Close()
	aplicarMigracionesAuditoria(t, admin)
	ctx := context.Background()

	// El DBA inserta un evento legítimo que luego intentará manipular.
	ref := "audit-dba-" + time.Now().Format("150405.000000")
	if _, err := admin.Exec(ctx,
		`INSERT INTO auditoria.eventos (referencia, ocurrido_en, hash_documento, resultado, pseudonimo)
		 VALUES ($1, now(), $2, 'ACEPTADA', 'tribunal-demo')`,
		ref, make([]byte, 32)); err != nil {
		t.Fatalf("preparando el evento a proteger: %v", err)
	}

	if _, err := admin.Exec(ctx, `UPDATE auditoria.eventos SET resultado = 'RECHAZADA' WHERE referencia = $1`, ref); err == nil {
		t.Fatal("el trigger debió rechazar el UPDATE de un DBA (SEC-21)")
	}
	if _, err := admin.Exec(ctx, `DELETE FROM auditoria.eventos WHERE referencia = $1`, ref); err == nil {
		t.Fatal("el trigger debió rechazar el DELETE de un DBA (SEC-21)")
	}

	// El evento permanece inalterado pese a los intentos del DBA.
	var resultado string
	if err := admin.QueryRow(ctx, `SELECT resultado FROM auditoria.eventos WHERE referencia = $1`, ref).Scan(&resultado); err != nil {
		t.Fatalf("el evento debió permanecer almacenado: %v", err)
	}
	if resultado != "ACEPTADA" {
		t.Fatalf("el evento fue alterado pese al trigger: resultado = %q", resultado)
	}

	// Alerta inmediata: cada intento generó su RAISE WARNING marcado SEC-21.
	got := alertas()
	if len(got) < 2 {
		t.Fatalf("se esperaban ≥2 alertas SEC-21 (UPDATE y DELETE), hubo %d: %v", len(got), got)
	}
	for _, a := range got {
		if !strings.Contains(a, "SEC-21 ALERTA") {
			t.Fatalf("alerta sin la marca esperada: %q", a)
		}
	}
}

// TestAuditoriaTriggerRechazaTruncate comprueba que ni siquiera un TRUNCATE del
// DBA puede vaciar el registro de auditoría (SEC-21), y que genera alerta.
func TestAuditoriaTriggerRechazaTruncate(t *testing.T) {
	admin, alertas := conectarAdminConAlertas(t)
	defer admin.Close()
	aplicarMigracionesAuditoria(t, admin)
	ctx := context.Background()

	if _, err := admin.Exec(ctx, `TRUNCATE auditoria.eventos`); err == nil {
		t.Fatal("el trigger debió rechazar el TRUNCATE de un DBA (SEC-21)")
	}
	if len(alertas()) == 0 {
		t.Fatal("el intento de TRUNCATE debió generar una alerta SEC-21 inmediata")
	}
}

// TestAuditoriaConservaIdentidadCifrada (SEC-19) prueba en vivo que el criptograma
// de identidad se persiste y se recupera íntegro para la revelación k-de-n, y que
// el pseudónimo verificable se almacena junto a él.
func TestAuditoriaConservaIdentidadCifrada(t *testing.T) {
	admin := conectarComo(t, cadenaAuditoriaAdmin)
	aplicarMigracionesAuditoria(t, admin)
	admin.Close()

	app := conectarComo(t, cadenaAuditoriaApp)
	defer app.Close()

	repo := NuevoRepositorioAuditoriaPostgres(app)
	ref := "audit-id-" + time.Now().Format("150405.000000")

	c1 := make([]byte, 32)
	for i := range c1 {
		c1[i] = byte(0x30 + i)
	}
	cifrado := append(append([]byte{}, c1...), make([]byte, 24+16)...) // C1||nonce||AEAD

	reg := registroIntegracion()
	reg.CifradoIdentidad = cifrado
	reg.PseudonimoEmisor = domain.PseudonimoVerificable(cifrado, []byte("clave-de-grupo-demo"))
	if err := repo.Registrar(context.Background(), ref, reg); err != nil {
		t.Fatalf("registrando evento con identidad cifrada: %v", err)
	}

	lista, err := repo.Listar(context.Background(), 200)
	if err != nil {
		t.Fatalf("listando: %v", err)
	}
	var hallado *RegistroAlmacenado
	for i := range lista {
		if lista[i].Referencia == ref {
			hallado = &lista[i]
			break
		}
	}
	if hallado == nil {
		t.Fatal("el evento con identidad cifrada no apareció")
	}
	if string(hallado.CifradoIdentidad) != string(cifrado) {
		t.Fatal("el criptograma de identidad no se conservó íntegro (revelación imposible)")
	}
	if hallado.PseudonimoEmisor != reg.PseudonimoEmisor {
		t.Fatalf("pseudónimo almacenado = %q; se esperaba %q", hallado.PseudonimoEmisor, reg.PseudonimoEmisor)
	}
}
