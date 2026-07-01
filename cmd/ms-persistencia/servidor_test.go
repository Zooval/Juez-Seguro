package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/persistencia"
)

// verificadorFalso simula el puerto de verificación de firma de grupo.
type verificadorFalso struct {
	err error
}

func (v verificadorFalso) Verificar(_, _, _ []byte) error { return v.err }

func nuevoServidorDePrueba(verificador verificadorFalso) *Servidor {
	repo := persistencia.NuevoRepositorioMemoria(time.Now)
	return NuevoServidor(repo, verificador, []byte("clave-tribunal"))
}

func sobreDePrueba() contracts.SobreFallo {
	return contracts.SobreFallo{
		Nonce:                "018f9b3e-0000-7000-8000-000000000010",
		EmitidoEn:            time.Now(),
		DocumentoCifrado:     []byte("documento-cifrado"),
		FirmaGrupo:           []byte("firma-de-grupo"),
		ClavePublicaTribunal: []byte("clave-publica"),
	}
}

func hacerPeticion(t *testing.T, srv *Servidor, metodo, ruta string, cuerpo any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if cuerpo != nil {
		if err := json.NewEncoder(&buf).Encode(cuerpo); err != nil {
			t.Fatalf("codificando cuerpo: %v", err)
		}
	}
	req := httptest.NewRequest(metodo, ruta, &buf)
	rec := httptest.NewRecorder()
	srv.Rutas().ServeHTTP(rec, req)
	return rec
}

func TestListarYClavePublica(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{}) // firma válida

	sent := contracts.SentenciaPenal{
		NumeroExpediente: "2026-00042",
		Fecha:            time.Now(),
		Veredicto:        contracts.VeredictoCulpable,
		Considerandos:    "Probada la responsabilidad.",
		Pena:             &contracts.Pena{Tipo: contracts.PenaPrivativaLibertad, DuracionMeses: 36},
	}
	doc, err := sent.Serializar()
	if err != nil {
		t.Fatalf("serializando sentencia: %v", err)
	}
	sobre := sobreDePrueba()
	sobre.DocumentoCifrado = doc
	if rec := hacerPeticion(t, srv, http.MethodPost, "/fallos", sobre); rec.Code != http.StatusCreated {
		t.Fatalf("almacenar: %d %s", rec.Code, rec.Body)
	}

	rec := hacerPeticion(t, srv, http.MethodGet, "/fallos", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("listar devolvió %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("falta cabecera CORS en el listado público")
	}
	var lista []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &lista); err != nil {
		t.Fatalf("lista inválida: %v", err)
	}
	if len(lista) != 1 || lista[0]["expediente"] != "2026-00042" || lista[0]["veredicto"] != "culpable" {
		t.Fatalf("listado público inesperado: %v", lista)
	}

	recK := hacerPeticion(t, srv, http.MethodGet, "/clave-tribunal", nil)
	if recK.Code != http.StatusOK {
		t.Fatalf("clave-tribunal devolvió %d", recK.Code)
	}
	var k map[string]string
	if err := json.Unmarshal(recK.Body.Bytes(), &k); err != nil {
		t.Fatalf("respuesta de clave inválida: %v", err)
	}
	if k["clave_publica"] == "" {
		t.Fatal("la clave pública del tribunal no debe estar vacía")
	}
}

func TestSalud(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{})
	rec := hacerPeticion(t, srv, http.MethodGet, "/salud", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("salud devolvió %d", rec.Code)
	}
}

func TestRecibirFalloValidoLoAlmacena(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{err: nil}) // firma válida
	sobre := sobreDePrueba()

	rec := hacerPeticion(t, srv, http.MethodPost, "/fallos", sobre)
	if rec.Code != http.StatusCreated {
		t.Fatalf("se esperaba 201, fue %d: %s", rec.Code, rec.Body)
	}

	// Debe poder consultarse, y la vista pública no debe traer identidad.
	recGet := hacerPeticion(t, srv, http.MethodGet, "/fallos/"+sobre.Nonce, nil)
	if recGet.Code != http.StatusOK {
		t.Fatalf("consulta devolvió %d", recGet.Code)
	}
	var vista map[string]any
	if err := json.Unmarshal(recGet.Body.Bytes(), &vista); err != nil {
		t.Fatalf("respuesta inválida: %v", err)
	}
	for _, prohibido := range []string{"juez", "emisor", "cedula", "identidad"} {
		if _, existe := vista[prohibido]; existe {
			t.Fatalf("la vista pública no debe exponer %q", prohibido)
		}
	}
	if _, ok := vista["marca_temporal"]; !ok {
		t.Fatal("la vista debe incluir la marca temporal del UUIDv7")
	}
}

func TestRecibirFalloConFirmaInvalidaSeRechaza(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{err: errFirma()})
	rec := hacerPeticion(t, srv, http.MethodPost, "/fallos", sobreDePrueba())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("se esperaba 401 por firma inválida, fue %d", rec.Code)
	}
}

func TestConsultarFalloInexistente(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{})
	rec := hacerPeticion(t, srv, http.MethodGet, "/fallos/no-existe", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("se esperaba 404, fue %d", rec.Code)
	}
}

func TestVerificarLedger(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{})
	_ = hacerPeticion(t, srv, http.MethodPost, "/fallos", sobreDePrueba())
	rec := hacerPeticion(t, srv, http.MethodGet, "/ledger/verificar", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 (ledger íntegro), fue %d", rec.Code)
	}
}

func TestIntegridadEndpoint(t *testing.T) {
	srv := nuevoServidorDePrueba(verificadorFalso{})
	if rec := hacerPeticion(t, srv, http.MethodPost, "/fallos", sobreDePrueba()); rec.Code != http.StatusCreated {
		t.Fatalf("almacenar: %d", rec.Code)
	}

	rec := hacerPeticion(t, srv, http.MethodGet, "/integridad", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 (íntegro), fue %d: %s", rec.Code, rec.Body)
	}
	var rep map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("reporte inválido: %v", err)
	}
	if rep["integro"] != true {
		t.Fatalf("se esperaba integro=true; got %v", rep["integro"])
	}
	if rep["revisados"].(float64) != 1 {
		t.Fatalf("revisados = %v; se esperaba 1", rep["revisados"])
	}
}

// errFirma devuelve un error no nil para simular firma inválida.
func errFirma() error { return &erroresFirma{} }

type erroresFirma struct{}

func (*erroresFirma) Error() string { return "firma inválida" }
