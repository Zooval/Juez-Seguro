package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestHashDocumentoDeterminista(t *testing.T) {
	datos := []byte("sentencia 042/2026")

	hash1 := HashDocumento(datos)
	hash2 := HashDocumento(datos)
	if hash1 != hash2 {
		t.Fatal("HashDocumento no es determinista para la misma entrada")
	}

	datosDiferentes := []byte("sentencia 043/2026")
	hashDiferente := HashDocumento(datosDiferentes)
	if hash1 == hashDiferente {
		t.Fatal("HashDocumento colisiona para entradas distintas")
	}
}

// TestEnlazarBloqueDetectaManipulacion verifica el invariante de SEC-24: alterar
// un bloque histórico rompe todos los enlaces posteriores de la cadena.
func TestEnlazarBloqueDetectaManipulacion(t *testing.T) {
	var genesis [32]byte // hashAnterior del primer bloque: cero

	doc1 := HashDocumento([]byte("fallo 1"))
	doc2 := HashDocumento([]byte("fallo 2"))

	bloque1 := EnlazarBloque(genesis, doc1)
	bloque2 := EnlazarBloque(bloque1, doc2)

	// Recalcular la cadena con el primer documento manipulado.
	docManipulado := HashDocumento([]byte("fallo 1 ALTERADO"))
	bloque1Falso := EnlazarBloque(genesis, docManipulado)
	bloque2Falso := EnlazarBloque(bloque1Falso, doc2)

	if bloque2 == bloque2Falso {
		t.Fatal("la cadena no detectó la manipulación del primer bloque")
	}
}

func TestIgualConstante(t *testing.T) {
	a := []byte{0x01, 0x02, 0x03}
	if !IgualConstante(a, []byte{0x01, 0x02, 0x03}) {
		t.Fatal("IgualConstante devolvió false para entradas iguales")
	}
	if IgualConstante(a, []byte{0x01, 0x02, 0x04}) {
		t.Fatal("IgualConstante devolvió true para entradas distintas")
	}
	if IgualConstante(a, []byte{0x01, 0x02}) {
		t.Fatal("IgualConstante devolvió true para longitudes distintas")
	}
}

func TestSerializarCanonicoEstable(t *testing.T) {
	tipo := struct {
		B string `json:"b"`
		A string `json:"a"`
	}{B: "dos", A: "uno"}

	p1, err := SerializarCanonico(tipo)
	if err != nil {
		t.Fatalf("SerializarCanonico devolvió error: %v", err)
	}
	p2, err := SerializarCanonico(tipo)
	if err != nil {
		t.Fatalf("SerializarCanonico devolvió error: %v", err)
	}
	if !bytes.Equal(p1, p2) {
		t.Fatalf("SerializarCanonico no es estable: %s vs %s", p1, p2)
	}
}

// verificadorFalso es una implementación de prueba del puerto
// VerificadorFirmaGrupo. Demuestra que la interfaz es utilizable sin acoplar el
// test a drand/kyber; NO implementa criptografía real.
type verificadorFalso struct {
	err error
}

func (v verificadorFalso) Verificar(_, _, _ []byte) error { return v.err }

func TestVerificadorFirmaGrupoEsUtilizableComoPuerto(t *testing.T) {
	var v VerificadorFirmaGrupo = verificadorFalso{err: nil}
	if err := v.Verificar([]byte("m"), []byte("f"), []byte("k")); err != nil {
		t.Fatalf("verificador válido devolvió error: %v", err)
	}

	esperado := errors.New("firma inválida")
	v = verificadorFalso{err: esperado}
	if err := v.Verificar(nil, nil, nil); !errors.Is(err, esperado) {
		t.Fatalf("Verificar() = %v; se esperaba %v", err, esperado)
	}
}
