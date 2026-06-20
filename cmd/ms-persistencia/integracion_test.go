//go:build integration

// Prueba end-to-end del servicio ms-persistencia contra PostgreSQL real (base de
// FALLOS con mTLS). Requiere el stack de docker-compose. Se ejecuta con:
//
//	go test -tags integration ./cmd/ms-persistencia/
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/persistencia"
)

const tlsParams = "sslmode=verify-full " +
	"sslrootcert=../../infra-ops/certs/ca.crt " +
	"sslcert=../../infra-ops/certs/client/client.crt " +
	"sslkey=../../infra-ops/certs/client/client.key"

const dsnAdmin = "host=localhost port=5433 dbname=fallos user=fallos_admin password=dev_fallos_admin_cambiar " + tlsParams
const dsnApp = "host=localhost port=5433 dbname=fallos user=fallos_app password=dev_fallos_app_cambiar " + tlsParams

func aplicarMigraciones(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	for _, archivo := range []string{
		"../../infra-ops/postgres/migrations/0001_fallos.sql",
		"../../infra-ops/postgres/migrations/0002_ledger.sql",
	} {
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

func TestServicioPersistenciaEndToEnd(t *testing.T) {
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, dsnAdmin)
	if err != nil {
		t.Fatalf("conectando como admin: %v", err)
	}
	defer admin.Close()
	aplicarMigraciones(t, admin)
	if _, err := admin.Exec(ctx, `TRUNCATE fallos.fallos`); err != nil {
		t.Fatalf("limpiando tabla: %v", err)
	}

	app, err := pgxpool.New(ctx, dsnApp)
	if err != nil {
		t.Fatalf("conectando como app (mínimo privilegio): %v", err)
	}
	defer app.Close()

	// El tribunal: una clave Ed25519. El servidor verifica contra la pública.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generando clave del tribunal: %v", err)
	}

	repo := persistencia.NuevoRepositorioPostgres(app)
	servidor := NuevoServidor(repo, crypto.VerificadorEd25519{}, pub)
	ts := httptest.NewServer(servidor.Rutas())
	defer ts.Close()

	// Cliente: genera UUIDv7 (sello temporal) y firma el documento.
	id, err := persistencia.GenerarUUIDv7()
	if err != nil {
		t.Fatalf("generando id: %v", err)
	}
	documento := []byte("RESOLUCION 042/2026 (cifrada en el cliente)")
	sobre := contracts.SobreFallo{
		Nonce:                id,
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     documento,
		FirmaGrupo:           ed25519.Sign(priv, documento),
		ClavePublicaTribunal: pub,
	}

	if codigo, _ := peticion(t, http.MethodPost, ts.URL+"/fallos", sobre); codigo != http.StatusCreated {
		t.Fatalf("POST /fallos: se esperaba 201, fue %d", codigo)
	}
	if codigo, _ := peticion(t, http.MethodGet, ts.URL+"/fallos/"+id, nil); codigo != http.StatusOK {
		t.Fatalf("GET /fallos: se esperaba 200, fue %d", codigo)
	}
	if codigo, _ := peticion(t, http.MethodGet, ts.URL+"/ledger/verificar", nil); codigo != http.StatusOK {
		t.Fatalf("ledger íntegro: se esperaba 200, fue %d", codigo)
	}

	// Un DBA altera un fallo histórico: la API debe reportar la cadena comprometida.
	if _, err := admin.Exec(ctx, `UPDATE fallos.fallos SET hash_documento = $1 WHERE id = $2`, bytes.Repeat([]byte{0xAB}, 32), id); err != nil {
		t.Fatalf("simulando alteración: %v", err)
	}
	if codigo, _ := peticion(t, http.MethodGet, ts.URL+"/ledger/verificar", nil); codigo != http.StatusConflict {
		t.Fatalf("tras la alteración: se esperaba 409, fue %d", codigo)
	}
}

func peticion(t *testing.T, metodo, url string, cuerpo any) (int, []byte) {
	t.Helper()
	var lector io.Reader
	if cuerpo != nil {
		datos, err := json.Marshal(cuerpo)
		if err != nil {
			t.Fatalf("codificando: %v", err)
		}
		lector = bytes.NewReader(datos)
	}
	req, err := http.NewRequest(metodo, url, lector)
	if err != nil {
		t.Fatalf("creando petición: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("ejecutando petición: %v", err)
	}
	defer resp.Body.Close()
	datos, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, datos
}
