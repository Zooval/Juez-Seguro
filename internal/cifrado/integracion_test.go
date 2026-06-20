//go:build integration

// Prueba de integración de SEC-25: demuestra contra PostgreSQL real (la base de
// FALLOS con mTLS) que un DBA con privilegios de superusuario no puede leer texto
// plano en reposo. Requiere el stack de docker-compose. Se ejecuta con:
//
//	go test -tags integration ./internal/cifrado/
package cifrado

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// cadenaDBA conecta como superusuario (fallos_admin), es decir, el DBA contra el
// que SEC-25 debe proteger.
const cadenaDBA = "host=localhost port=5433 dbname=fallos user=fallos_admin password=dev_fallos_admin_cambiar " +
	"sslmode=verify-full " +
	"sslrootcert=../../infra-ops/certs/ca.crt " +
	"sslcert=../../infra-ops/certs/client/client.crt " +
	"sslkey=../../infra-ops/certs/client/client.key"

func TestDBANoVeTextoPlanoEnReposo(t *testing.T) {
	ctx := context.Background()

	// La aplicación cifra la resolución con SU clave (env/KMS), no la BD.
	c, err := NuevoCifrador(claveDePrueba())
	if err != nil {
		t.Fatalf("construyendo cifrador: %v", err)
	}
	resolucion := []byte("RESOLUCION 042/2026: ha lugar. Identidad y motivos reservados.")
	cifrado, err := c.Cifrar(resolucion)
	if err != nil {
		t.Fatalf("cifrando: %v", err)
	}

	// El DBA (superusuario) almacena y luego inspecciona el almacenamiento.
	dba, err := pgxpool.New(ctx, cadenaDBA)
	if err != nil {
		t.Fatalf("conectando como DBA: %v", err)
	}
	defer dba.Close()

	if _, err := dba.Exec(ctx,
		`CREATE TABLE IF NOT EXISTS fallos.cifrado_demo (id TEXT PRIMARY KEY, contenido BYTEA NOT NULL)`); err != nil {
		t.Fatalf("creando tabla demo: %v", err)
	}
	id := "res-" + time.Now().Format("150405.000000")
	if _, err := dba.Exec(ctx, `INSERT INTO fallos.cifrado_demo (id, contenido) VALUES ($1, $2)`, id, cifrado); err != nil {
		t.Fatalf("insertando: %v", err)
	}

	// El DBA lee la columna cruda directamente del almacenamiento.
	var enReposo []byte
	if err := dba.QueryRow(ctx, `SELECT contenido FROM fallos.cifrado_demo WHERE id = $1`, id).Scan(&enReposo); err != nil {
		t.Fatalf("leyendo como DBA: %v", err)
	}

	// Criterio 1: lo que ve el DBA NO es texto plano.
	if bytes.Contains(enReposo, []byte("RESOLUCION")) || bytes.Contains(enReposo, []byte("ha lugar")) || bytes.Equal(enReposo, resolucion) {
		t.Fatal("el DBA pudo ver texto plano en reposo (viola SEC-25)")
	}

	// La aplicación, con su clave, sí recupera el texto plano.
	plano, err := c.Descifrar(enReposo)
	if err != nil || !bytes.Equal(plano, resolucion) {
		t.Fatalf("la aplicación debería poder descifrar lo almacenado: %v", err)
	}
}
