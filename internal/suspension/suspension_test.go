package suspension

import "testing"

func TestSuspensionEnMemoria(t *testing.T) {
	r := NuevoEnMemoria()
	clave := []byte{0x01, 0x02, 0x03}

	if r.EstaSuspendida(clave) {
		t.Fatal("una clave nueva no debe estar suspendida")
	}
	r.Suspender(clave)
	if !r.EstaSuspendida(clave) {
		t.Fatal("la clave suspendida debe reportarse como tal")
	}
	if r.EstaSuspendida([]byte{0x09}) {
		t.Fatal("otra clave no debe verse afectada")
	}
	r.Rehabilitar(clave)
	if r.EstaSuspendida(clave) {
		t.Fatal("tras rehabilitar, la clave no debe estar suspendida")
	}
}

func TestClaveVaciaNuncaSuspendida(t *testing.T) {
	r := NuevoEnMemoria()
	r.Suspender(nil) // no debería registrar una clave vacía como bloqueante
	if r.EstaSuspendida(nil) || r.EstaSuspendida([]byte{}) {
		t.Fatal("una clave vacía nunca debe considerarse suspendida")
	}
}
