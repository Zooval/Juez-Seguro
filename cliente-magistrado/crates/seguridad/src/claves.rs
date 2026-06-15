//! SEC-08 — Generación local del par de claves de identidad del magistrado.
//!
//! Criterio de aceptación:
//! > Dado un juez autorizado, cuando active el cliente seguro, entonces se debe
//! > generar localmente un par de claves y registrar la clave pública en el
//! > administrador de identidades. Dado el proceso de generación, cuando
//! > finalice, entonces la clave privada no debe enviarse ni almacenarse en el
//! > backend.
//!
//! La generación usa la fuente de entropía verificada de SEC-09: si la entropía
//! es insuficiente, la creación se cancela (regla §7.2, sin RNG propio). La
//! clave de firma (privada) es la única fuente de verdad y jamás se serializa
//! hacia afuera; solo se expone la clave de verificación (pública) para
//! registrarla en el Padrón de Claves Públicas.

use frost_ed25519::{SigningKey, VerifyingKey};

use crate::entropia::{self, ErrorEntropia};

/// Error de la generación o exportación del par de claves.
#[derive(Debug)]
pub enum ErrorClaves {
    /// La fuente de entropía no superó la verificación de SEC-09.
    EntropiaInsuficiente(ErrorEntropia),
    /// Falló la serialización de la clave pública para su registro.
    Serializacion,
}

impl core::fmt::Display for ErrorClaves {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ErrorClaves::EntropiaInsuficiente(e) => {
                write!(f, "no se pudo generar el par de claves: {e}")
            }
            ErrorClaves::Serializacion => {
                write!(f, "no se pudo serializar la clave pública para su registro")
            }
        }
    }
}

impl std::error::Error for ErrorClaves {}

impl From<ErrorEntropia> for ErrorClaves {
    fn from(e: ErrorEntropia) -> Self {
        ErrorClaves::EntropiaInsuficiente(e)
    }
}

/// Par de claves de identidad del magistrado.
///
/// Mantiene únicamente la clave de firma (privada); la clave de verificación
/// (pública) se deriva de ella bajo demanda. `SigningKey` se sobreescribe en
/// memoria al destruirse (frost-ed25519 implementa `ZeroizeOnDrop`), lo que
/// anticipa SEC-11.
pub struct ParDeClaves {
    clave_firma: SigningKey,
}

impl ParDeClaves {
    /// Genera un par de claves localmente con la fuente de entropía verificada
    /// (SEC-09). Cancela con error si la entropía es insuficiente.
    pub fn generar() -> Result<Self, ErrorClaves> {
        let mut fuente = entropia::fuente_verificada()?;
        let clave_firma = SigningKey::new(&mut fuente);
        Ok(Self { clave_firma })
    }

    /// Deriva la clave pública de verificación a partir de la privada.
    pub fn clave_verificacion(&self) -> VerifyingKey {
        VerifyingKey::from(&self.clave_firma)
    }

    /// Serializa la clave pública en su forma canónica de 32 bytes, lista para
    /// registrarse en el administrador de identidades (Padrón de Claves
    /// Públicas). Nunca expone la clave privada.
    pub fn clave_publica_registrable(&self) -> Result<Vec<u8>, ErrorClaves> {
        self.clave_verificacion()
            .serialize()
            .map_err(|_| ErrorClaves::Serializacion)
    }

    /// Acceso a la clave de firma para el proceso de firma de grupo (SEC-10).
    /// Permanece dentro del proceso del cliente; la privada nunca se serializa.
    pub fn clave_firma(&self) -> &SigningKey {
        &self.clave_firma
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generar_produce_clave_publica_registrable() {
        let par = ParDeClaves::generar().expect("la entropía del sistema debe estar sana");
        let publica = par
            .clave_publica_registrable()
            .expect("la clave pública debe serializarse");
        assert_eq!(publica.len(), 32, "una clave pública ed25519 mide 32 bytes");
        assert!(publica.iter().any(|&b| b != 0), "la clave no debe ser nula");
    }

    #[test]
    fn dos_generaciones_producen_claves_distintas() {
        let a = ParDeClaves::generar()
            .unwrap()
            .clave_publica_registrable()
            .unwrap();
        let b = ParDeClaves::generar()
            .unwrap()
            .clave_publica_registrable()
            .unwrap();
        assert_ne!(
            a, b,
            "cada activación del cliente debe producir una clave nueva"
        );
    }

    /// Verifica que el par generado es criptográficamente funcional: una firma
    /// producida con la clave privada se valida con la pública derivada.
    #[test]
    fn el_par_generado_firma_y_verifica() {
        let par = ParDeClaves::generar().unwrap();
        let mut fuente = entropia::fuente_verificada().unwrap();

        let mensaje = b"fallo judicial 042/2026";
        let firma = par.clave_firma().sign(&mut fuente, mensaje);

        par.clave_verificacion()
            .verify(mensaje, &firma)
            .expect("la firma debe verificarse con la clave pública del par");
    }
}
