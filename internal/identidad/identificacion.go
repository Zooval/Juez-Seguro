// Package identidad implementa la identificación inicial del usuario en la
// frontera (RF-02 / SEC-02, componentes Common Criteria FIA_UID.1 / FIA_UAU.1):
// se exige identificación antes de cualquier acción judicial y un identificador
// inválido se rechaza sin revelar si la cuenta existe (evita la enumeración de
// cuentas). Es lógica pura, desacoplada del transporte (§7.4); el gateway mapea
// el resultado a la respuesta HTTP correspondiente.
package identidad

import "unicode"

// ResultadoIdentificacion es el desenlace de un intento de identificación.
type ResultadoIdentificacion int

const (
	// RequiereIdentificacion: no se presentó identificador. El usuario no
	// identificado debe ser redirigido al proceso de identificación.
	RequiereIdentificacion ResultadoIdentificacion = iota
	// Denegado: acceso denegado con respuesta genérica. Es el MISMO resultado
	// para un identificador malformado o uno no registrado, de modo que no se
	// revele si la cuenta existe.
	Denegado
	// Identificado: el identificador es válido y está registrado en el Padrón.
	Identificado
)

// MensajeGenerico es la respuesta uniforme para cualquier denegación. Al ser
// idéntico para "cuenta inexistente" y "identificador inválido", un atacante no
// puede distinguir ambos casos (anti-enumeración).
const MensajeGenerico = "no fue posible identificar al usuario"

// longitudMaxIdentificador acota el identificador admitido para evitar abusos.
const longitudMaxIdentificador = 256

// RepositorioIdentidad abstrae la consulta al Padrón de identidades. La
// implementación concreta (consulta a la base/Padrón) la provee el gateway.
type RepositorioIdentidad interface {
	// EstaRegistrado indica si el identificador corresponde a una identidad
	// registrada. Debe resolverse en tiempo constante respecto del identificador
	// para no filtrar la existencia de la cuenta por temporización.
	EstaRegistrado(identificador string) bool
}

// Servicio resuelve la identificación inicial contra un Padrón.
type Servicio struct {
	repo RepositorioIdentidad
}

// NuevoServicio construye el servicio de identificación sobre el repositorio
// dado.
func NuevoServicio(repo RepositorioIdentidad) *Servicio {
	return &Servicio{repo: repo}
}

// Identificar procesa un intento de identificación inicial:
//   - sin identificador  -> RequiereIdentificacion (redirección al proceso);
//   - identificador malformado o no registrado -> Denegado (indistinguibles);
//   - identificador válido y registrado -> Identificado.
//
// Las dos rutas de fallo devuelven exactamente el mismo resultado, por lo que la
// respuesta no revela si la cuenta existe (RF-02).
func (s *Servicio) Identificar(identificador string) ResultadoIdentificacion {
	if identificador == "" {
		return RequiereIdentificacion
	}
	if !identificadorBienFormado(identificador) {
		return Denegado
	}
	if !s.repo.EstaRegistrado(identificador) {
		return Denegado
	}
	return Identificado
}

// identificadorBienFormado valida la forma del identificador (longitud y juego
// de caracteres) antes de consultarlo, rechazando entradas malformadas con el
// mismo resultado que una cuenta inexistente.
func identificadorBienFormado(id string) bool {
	if len(id) > longitudMaxIdentificador {
		return false
	}
	for _, r := range id {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' || r == '@') {
			return false
		}
	}
	return true
}
