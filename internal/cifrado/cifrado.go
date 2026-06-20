// Package cifrado provee cifrado autenticado en reposo (SEC-25 / RF-25,
// FDP_SDC.1) para borradores, dictámenes y resoluciones.
//
// Usa AES-256-GCM de la biblioteca estándar (cifrado autenticado, no es
// criptografía casera) con una clave que posee la APLICACIÓN —variable de
// entorno / KMS—, nunca la base de datos. De este modo, un administrador de base
// de datos con acceso directo al almacenamiento, o un respaldo extraído, solo
// contienen texto cifrado: sin la clave de la aplicación no hay texto plano.
package cifrado

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// TamanoClave es la longitud de la clave AES-256 en bytes.
const TamanoClave = 32

var (
	// ErrClaveInvalida indica que la clave no mide 32 bytes (AES-256).
	ErrClaveInvalida = errors.New("cifrado: la clave debe medir 32 bytes (AES-256)")
	// ErrCifradoCorrupto indica que el texto cifrado es inválido, está truncado o
	// fue alterado (la autenticación GCM falló).
	ErrCifradoCorrupto = errors.New("cifrado: el texto cifrado es inválido o fue alterado")
)

// Cifrador realiza cifrado autenticado AES-256-GCM de datos en reposo.
type Cifrador struct {
	gcm cipher.AEAD
}

// NuevoCifrador construye el cifrador con una clave de 32 bytes. La clave proviene
// de la configuración de la aplicación (env/KMS) y jamás se almacena en la base.
func NuevoCifrador(clave []byte) (*Cifrador, error) {
	if len(clave) != TamanoClave {
		return nil, ErrClaveInvalida
	}
	bloque, err := aes.NewCipher(clave)
	if err != nil {
		return nil, fmt.Errorf("cifrado: inicializando AES: %w", err)
	}
	gcm, err := cipher.NewGCM(bloque)
	if err != nil {
		return nil, fmt.Errorf("cifrado: inicializando GCM: %w", err)
	}
	return &Cifrador{gcm: gcm}, nil
}

// Cifrar devuelve `nonce || ciphertext+tag`. Cada operación usa un nonce
// aleatorio fresco (crypto/rand), por lo que cifrar el mismo texto dos veces
// produce salidas distintas y no filtra igualdad de contenidos.
func (c *Cifrador) Cifrar(textoPlano []byte) ([]byte, error) {
	nonce := make([]byte, c.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("cifrado: generando nonce: %w", err)
	}
	return c.gcm.Seal(nonce, nonce, textoPlano, nil), nil
}

// Descifrar valida la autenticidad y devuelve el texto plano. Falla con
// ErrCifradoCorrupto si el texto fue alterado, está truncado, o si la clave es
// incorrecta.
func (c *Cifrador) Descifrar(cifrado []byte) ([]byte, error) {
	tamNonce := c.gcm.NonceSize()
	if len(cifrado) < tamNonce {
		return nil, ErrCifradoCorrupto
	}
	nonce, texto := cifrado[:tamNonce], cifrado[tamNonce:]
	plano, err := c.gcm.Open(nil, nonce, texto, nil)
	if err != nil {
		return nil, ErrCifradoCorrupto
	}
	return plano, nil
}
