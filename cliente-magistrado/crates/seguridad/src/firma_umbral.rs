//! SEC-15 / SEC-10 / SEC-16 — Firma de grupo por umbral (k-de-n) con FROST.
//!
//! Criterio de aceptación (SEC-15 / SEC-16):
//! > La firma de un fallo requiere la colaboración de `k` custodios; la firma
//! > agregada demuestra que el fallo proviene de un miembro legítimo del
//! > tribunal sin revelar qué custodios la produjeron.
//!
//! Sustituye el firmado **provisional de una sola llave** por el flujo de firma
//! de umbral de `frost-ed25519`, usando las shares producidas por la ceremonia
//! [`crate::dkg`]:
//!   1. **Ronda 1:** cada custodio firmante genera nonces secretos y publica sus
//!      `SigningCommitments` al coordinador (`round1::commit`).
//!   2. **Coordinador:** arma un `SigningPackage(commitments, mensaje)`.
//!   3. **Ronda 2:** cada custodio produce su `SignatureShare` (`round2::sign`).
//!   4. **Agregación:** el coordinador combina las shares en una `Signature`
//!      (`aggregate`).
//!
//! Decisión de diseño que NO cambia (regla §7.2): una firma agregada
//! **FROST(Ed25519) es una firma Ed25519 estándar (RFC 8032)**. Por eso el
//! validador y la persistencia la verifican con `crypto/ed25519` contra la clave
//! de grupo, **sin tocarse**. Aquí no se implementa matemática propia: toda la
//! criptografía la realiza `frost-ed25519`.

use std::collections::BTreeMap;

use frost_ed25519::round1::{SigningCommitments, SigningNonces};
use frost_ed25519::round2::SignatureShare;
use frost_ed25519::{aggregate, Identifier, SigningPackage};

use crate::dkg::{IdCustodio, ResultadoCeremonia};
use crate::entropia::{self, ErrorEntropia};

/// Error de la firma de umbral.
#[derive(Debug)]
pub enum ErrorFirmaUmbral {
    /// El subconjunto de firmantes no alcanza el umbral `k` del grupo.
    QuorumInsuficiente { requerido: u16, presente: usize },
    /// Se indicó un custodio que no participó en la ceremonia.
    CustodioDesconocido(IdCustodio),
    /// La fuente de entropía no superó la verificación de SEC-09.
    Entropia(ErrorEntropia),
    /// `frost-ed25519` rechazó la firma (share inválida, agregación fallida…).
    Protocolo(frost_ed25519::Error),
}

impl core::fmt::Display for ErrorFirmaUmbral {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ErrorFirmaUmbral::QuorumInsuficiente { requerido, presente } => write!(
                f,
                "quórum insuficiente para firmar: se requieren {requerido} custodios, hay {presente}"
            ),
            ErrorFirmaUmbral::CustodioDesconocido(id) => {
                write!(f, "el custodio {} no participó en la ceremonia", id.ordinal())
            }
            ErrorFirmaUmbral::Entropia(e) => write!(f, "no se pudo firmar: {e}"),
            ErrorFirmaUmbral::Protocolo(e) => write!(f, "el protocolo de firma rechazó la operación: {e}"),
        }
    }
}

impl std::error::Error for ErrorFirmaUmbral {}

impl From<ErrorEntropia> for ErrorFirmaUmbral {
    fn from(e: ErrorEntropia) -> Self {
        ErrorFirmaUmbral::Entropia(e)
    }
}

impl From<frost_ed25519::Error> for ErrorFirmaUmbral {
    fn from(e: frost_ed25519::Error) -> Self {
        ErrorFirmaUmbral::Protocolo(e)
    }
}

/// Firma `mensaje` con un subconjunto de `firmantes` custodios usando la firma
/// de umbral de FROST, y devuelve la firma agregada en sus 64 bytes canónicos
/// (formato Ed25519, lista para el campo `firma_grupo` del `SobreFallo`).
///
/// `firmantes` debe contener al menos `k` custodios distintos de la ceremonia.
/// La firma resultante verifica con la clave de grupo bajo `crypto/ed25519`, por
/// lo que el validador la acepta sin cambios. El subconjunto concreto de
/// firmantes no queda registrado en la firma (SEC-13/16: inenlazabilidad).
///
/// Ejecuta el protocolo localmente (coordinador + custodios en el mismo
/// proceso), apto para desarrollo, pruebas y la herramienta de ceremonia. En
/// producción cada ronda viaja por canal autenticado (mTLS / NATS).
pub fn firmar_con_umbral(
    ceremonia: &ResultadoCeremonia,
    firmantes: &[IdCustodio],
    mensaje: &[u8],
) -> Result<Vec<u8>, ErrorFirmaUmbral> {
    let requerido = umbral(ceremonia);
    if firmantes.len() < requerido as usize {
        return Err(ErrorFirmaUmbral::QuorumInsuficiente {
            requerido,
            presente: firmantes.len(),
        });
    }

    // --- Ronda 1: cada firmante genera (nonces secretos, compromisos públicos). ---
    let mut nonces: BTreeMap<Identifier, SigningNonces> = BTreeMap::new();
    let mut compromisos: BTreeMap<Identifier, SigningCommitments> = BTreeMap::new();
    for id in firmantes {
        let key_package = key_package_de(ceremonia, *id)?;
        let identificador = *key_package.identifier();
        let mut fuente = entropia::fuente_verificada()?;
        let (nonce, compromiso) =
            frost_ed25519::round1::commit(key_package.signing_share(), &mut fuente);
        nonces.insert(identificador, nonce);
        compromisos.insert(identificador, compromiso);
    }

    // --- Coordinador: arma el paquete de firma sobre el mensaje. ---
    let paquete_firma = SigningPackage::new(compromisos, mensaje);

    // --- Ronda 2: cada firmante produce su share de firma. ---
    let mut shares_firma: BTreeMap<Identifier, SignatureShare> = BTreeMap::new();
    for id in firmantes {
        let key_package = key_package_de(ceremonia, *id)?;
        let identificador = *key_package.identifier();
        let nonce = nonces
            .get(&identificador)
            .expect("cada firmante generó sus nonces en la ronda 1");
        let share = frost_ed25519::round2::sign(&paquete_firma, nonce, key_package)?;
        shares_firma.insert(identificador, share);
    }

    // --- Agregación: combina las shares en una firma Ed25519 estándar. ---
    let firma = aggregate(&paquete_firma, &shares_firma, ceremonia.clave_grupo())?;
    firma.serialize().map_err(ErrorFirmaUmbral::from)
}

/// Umbral `k` del grupo (mínimo de firmantes). FROST lo embebe en el
/// `PublicKeyPackage`; si faltara (paquetes pre-3.0.0), se asume el tamaño del
/// grupo, que es el caso más conservador.
fn umbral(ceremonia: &ResultadoCeremonia) -> u16 {
    ceremonia
        .clave_grupo()
        .min_signers()
        .unwrap_or(ceremonia.shares().len() as u16)
}

fn key_package_de(
    ceremonia: &ResultadoCeremonia,
    id: IdCustodio,
) -> Result<&frost_ed25519::keys::KeyPackage, ErrorFirmaUmbral> {
    ceremonia
        .shares()
        .iter()
        .find(|s| s.id() == id)
        .map(|s| s.key_package())
        .ok_or(ErrorFirmaUmbral::CustodioDesconocido(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::ejecutar_ceremonia_local;
    use frost_ed25519::VerifyingKey;

    const MENSAJE: &[u8] = b"RESOLUCION 042/2026: ha lugar al recurso.";

    fn ids(ordinales: &[u16]) -> Vec<IdCustodio> {
        ordinales
            .iter()
            .map(|o| IdCustodio::nuevo(*o).unwrap())
            .collect()
    }

    #[test]
    fn dos_de_tres_firman_y_la_clave_de_grupo_verifica() {
        let ceremonia = ejecutar_ceremonia_local(3, 2).unwrap();
        let firma = firmar_con_umbral(&ceremonia, &ids(&[1, 2]), MENSAJE)
            .expect("dos custodios deben poder firmar en un esquema 2-de-3");

        // Verificación con la ecuación de verificación Ed25519/RFC 8032 que
        // expone FROST. La prueba de compatibilidad entre lenguajes (que el
        // validador Go la acepta con `crypto/ed25519`) la da el vector real en
        // `internal/crypto/firma_grupo_umbral_vector_test.go`.
        let clave = ceremonia.clave_grupo().verifying_key();
        let firma_frost = frost_ed25519::Signature::deserialize(&firma).unwrap();
        clave
            .verify(MENSAJE, &firma_frost)
            .expect("la firma de umbral debe verificar con la clave de grupo");
        assert_eq!(firma.len(), 64, "una firma Ed25519 mide 64 bytes");
    }

    #[test]
    fn cualquier_subconjunto_de_k_custodios_firma() {
        let ceremonia = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = ceremonia.clave_grupo().verifying_key();
        for subconjunto in [vec![1, 2], vec![1, 3], vec![2, 3]] {
            let firma = firmar_con_umbral(&ceremonia, &ids(&subconjunto), MENSAJE).unwrap();
            let firma_frost = frost_ed25519::Signature::deserialize(&firma).unwrap();
            clave.verify(MENSAJE, &firma_frost).unwrap_or_else(|_| {
                panic!("el subconjunto {subconjunto:?} debe firmar válidamente")
            });
        }
    }

    #[test]
    fn menos_de_k_custodios_no_alcanzan_el_quorum() {
        let ceremonia = ejecutar_ceremonia_local(3, 2).unwrap();
        let resultado = firmar_con_umbral(&ceremonia, &ids(&[1]), MENSAJE);
        assert!(matches!(
            resultado,
            Err(ErrorFirmaUmbral::QuorumInsuficiente {
                requerido: 2,
                presente: 1
            })
        ));
    }

    #[test]
    fn la_firma_no_verifica_si_se_altera_un_solo_byte() {
        // SEC-17: la modificación de un solo carácter debe invalidar la firma.
        let ceremonia = ejecutar_ceremonia_local(3, 2).unwrap();
        let firma = firmar_con_umbral(&ceremonia, &ids(&[2, 3]), MENSAJE).unwrap();
        let clave = ceremonia.clave_grupo().verifying_key();
        let firma_frost = frost_ed25519::Signature::deserialize(&firma).unwrap();

        let mut alterado = MENSAJE.to_vec();
        alterado[0] ^= 0x01;
        assert!(
            clave.verify(&alterado, &firma_frost).is_err(),
            "alterar el mensaje debe invalidar la firma"
        );
    }

    #[test]
    fn umbral_5_de_3_requiere_al_menos_tres_firmantes() {
        let ceremonia = ejecutar_ceremonia_local(5, 3).unwrap();
        assert!(firmar_con_umbral(&ceremonia, &ids(&[1, 4]), MENSAJE).is_err());
        let firma = firmar_con_umbral(&ceremonia, &ids(&[1, 3, 5]), MENSAJE).unwrap();
        let firma_frost = frost_ed25519::Signature::deserialize(&firma).unwrap();
        ceremonia
            .clave_grupo()
            .verifying_key()
            .verify(MENSAJE, &firma_frost)
            .unwrap();
    }

    /// Comprueba que `VerifyingKey` de FROST y los bytes serializados coinciden,
    /// garantizando que el hex que se exporta a Go corresponde a la clave usada.
    #[test]
    fn los_bytes_de_la_clave_de_grupo_corresponden_a_la_verifying_key() {
        let ceremonia = ejecutar_ceremonia_local(3, 2).unwrap();
        let bytes = ceremonia.clave_grupo_bytes().unwrap();
        let reconstruida = VerifyingKey::deserialize(&bytes).unwrap();
        assert_eq!(&reconstruida, ceremonia.clave_grupo().verifying_key());
    }
}
