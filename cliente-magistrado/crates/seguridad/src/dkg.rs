//! SEC-15 — Generación distribuida de la clave del tribunal (DKG, k-de-n).
//!
//! Criterio de aceptación (SEC-15 / §5 «Ceremonia DKG Asíncrona»):
//! > La clave del grupo se genera de forma descentralizada: ningún custodio
//! > —ni un dealer central— llega a poseer la clave privada completa. Cada
//! > custodio retiene únicamente su parte secreta de largo plazo; la clave
//! > pública grupal queda registrada de forma nativa.
//!
//! Esta es la pieza que sustituye la clave **provisional de una sola llave**
//! (`firmar_fallo`/`cmd/firmar`) por una clave **distribuida**: se ejecuta el
//! protocolo FROST DKG (`frost_ed25519::keys::dkg`, tres partes) entre `n`
//! custodios del tribunal con umbral `k`. La salida es:
//!   - una **clave de grupo** de 32 bytes (`PublicKeyPackage::verifying_key`),
//!     que es el nuevo `TRIBUNAL_CLAVE_PUBLICA` configurado en el validador y la
//!     persistencia (que la verifican con `crypto/ed25519`, sin cambios);
//!   - un `KeyPackage` por custodio (su **share secreta**), que nunca sale del
//!     proceso ni se persiste en claro (SEC-08/11: `frost-ed25519` deriva
//!     `ZeroizeOnDrop` sobre los `SecretPackage`/`KeyPackage`).
//!
//! Regla §7.2 (cero criptografía casera): toda la matemática del DKG la realiza
//! `frost-ed25519`; este módulo solo orquesta las rondas y modela el dominio.
//! Regla §7.4 (diseño desacoplado): la lógica es pura (sin red); el transporte
//! autenticado de los paquetes de ronda 2 (mTLS / NATS) es responsabilidad del
//! adaptador que la consuma.

use std::collections::BTreeMap;

use frost_ed25519::keys::dkg::{part1, part2, part3, round1, round2};
use frost_ed25519::keys::{KeyPackage, PublicKeyPackage};
use frost_ed25519::Identifier;

use crate::entropia::{self, ErrorEntropia};

/// Error de la ceremonia DKG.
#[derive(Debug)]
pub enum ErrorDkg {
    /// Parámetros inválidos: se exige `2 <= k <= n`.
    ParametrosInvalidos { n: u16, k: u16 },
    /// La fuente de entropía no superó la verificación de SEC-09.
    Entropia(ErrorEntropia),
    /// `frost-ed25519` rechazó una de las rondas (paquete inconsistente, número
    /// incorrecto de participantes, share inválido, etc.).
    Protocolo(frost_ed25519::Error),
    /// Los custodios no convergieron a la misma clave de grupo: indicio de
    /// manipulación de los paquetes en tránsito.
    ClaveDeGrupoDivergente,
}

impl core::fmt::Display for ErrorDkg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ErrorDkg::ParametrosInvalidos { n, k } => {
                write!(
                    f,
                    "parámetros DKG inválidos: se exige 2 <= k <= n (n={n}, k={k})"
                )
            }
            ErrorDkg::Entropia(e) => write!(f, "no se pudo ejecutar el DKG: {e}"),
            ErrorDkg::Protocolo(e) => write!(f, "el protocolo DKG rechazó una ronda: {e}"),
            ErrorDkg::ClaveDeGrupoDivergente => {
                write!(f, "los custodios no convergieron a la misma clave de grupo")
            }
        }
    }
}

impl std::error::Error for ErrorDkg {}

impl From<ErrorEntropia> for ErrorDkg {
    fn from(e: ErrorEntropia) -> Self {
        ErrorDkg::Entropia(e)
    }
}

impl From<frost_ed25519::Error> for ErrorDkg {
    fn from(e: frost_ed25519::Error) -> Self {
        ErrorDkg::Protocolo(e)
    }
}

/// Identificador estable de un custodio dentro de la ceremonia (1..=n).
///
/// FROST exige identificadores no nulos; este envoltorio rechaza el 0 y traduce
/// un ordinal humano (custodio 1, 2, 3…) al `Identifier` del protocolo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IdCustodio(u16);

impl IdCustodio {
    /// Crea el identificador del custodio `ordinal` (debe ser >= 1).
    pub fn nuevo(ordinal: u16) -> Result<Self, ErrorDkg> {
        if ordinal == 0 {
            return Err(ErrorDkg::ParametrosInvalidos { n: 0, k: 0 });
        }
        Ok(IdCustodio(ordinal))
    }

    /// Ordinal humano del custodio.
    pub fn ordinal(self) -> u16 {
        self.0
    }

    fn frost(self) -> Result<Identifier, ErrorDkg> {
        Identifier::try_from(self.0).map_err(ErrorDkg::from)
    }
}

/// Parte secreta de largo plazo de un custodio tras completar la ceremonia.
///
/// Contiene el `KeyPackage` de FROST: la share del custodio y la clave de grupo.
/// El `KeyPackage` es `ZeroizeOnDrop`, de modo que la share se sobreescribe en
/// memoria al destruirse (SEC-11). Jamás debe serializarse en claro ni enviarse
/// al backend (SEC-08).
pub struct ShareCustodio {
    id: IdCustodio,
    paquete: KeyPackage,
}

impl ShareCustodio {
    /// Identificador del custodio dueño de la share.
    pub fn id(&self) -> IdCustodio {
        self.id
    }

    /// Acceso a la share para el proceso de firma de umbral (SEC-10/15).
    /// Permanece dentro del proceso del custodio.
    pub fn key_package(&self) -> &KeyPackage {
        &self.paquete
    }
}

/// Resultado de una ceremonia DKG completada.
pub struct ResultadoCeremonia {
    /// Clave pública del grupo (idéntica para todos los custodios). Sus 32 bytes
    /// canónicos son el nuevo `TRIBUNAL_CLAVE_PUBLICA`.
    clave_grupo: PublicKeyPackage,
    /// Share secreta de cada custodio. En una ceremonia real cada `ShareCustodio`
    /// vive en su propio proceso; aquí se devuelven juntas para orquestar
    /// pruebas y la firma de umbral de desarrollo.
    shares: Vec<ShareCustodio>,
}

impl ResultadoCeremonia {
    /// `PublicKeyPackage` del grupo, necesario para agregar firmas de umbral.
    pub fn clave_grupo(&self) -> &PublicKeyPackage {
        &self.clave_grupo
    }

    /// Shares secretas de los custodios.
    pub fn shares(&self) -> &[ShareCustodio] {
        &self.shares
    }

    /// Clave pública del grupo en sus 32 bytes canónicos (formato Ed25519),
    /// lista para configurarse como `TRIBUNAL_CLAVE_PUBLICA`.
    pub fn clave_grupo_bytes(&self) -> Result<Vec<u8>, ErrorDkg> {
        self.clave_grupo
            .verifying_key()
            .serialize()
            .map_err(ErrorDkg::from)
    }
}

/// Ejecuta la ceremonia DKG completa de `n` custodios con umbral `k`, en
/// memoria y sin red, devolviendo la clave de grupo y las `n` shares.
///
/// Modela las tres rondas de `frost_ed25519::keys::dkg` tal cual ocurren en una
/// ceremonia real, pero ejecutadas localmente (apta para desarrollo y pruebas):
///   1. Cada custodio corre `part1` y difunde su `round1::Package`.
///   2. Cada custodio corre `part2` con los paquetes de ronda 1 de los demás y
///      genera un `round2::Package` **por destinatario** (envío P2P en prod).
///   3. Cada custodio corre `part3` con los paquetes de ronda 1 de los demás y
///      los de ronda 2 dirigidos a él, obteniendo su `KeyPackage` y la clave de
///      grupo.
///
/// Finalmente comprueba que todos convergieron a la misma clave de grupo.
///
/// La aleatoriedad proviene de la fuente verificada de SEC-09; si no supera la
/// prueba de salud, la ceremonia se cancela (regla §7.2).
pub fn ejecutar_ceremonia_local(n: u16, k: u16) -> Result<ResultadoCeremonia, ErrorDkg> {
    if k < 2 || k > n {
        return Err(ErrorDkg::ParametrosInvalidos { n, k });
    }

    let ids: Vec<IdCustodio> = (1..=n).map(IdCustodio::nuevo).collect::<Result<_, _>>()?;

    // --- Ronda 1: cada custodio produce (secreto1, paquete1) y se difunde. ---
    let mut secretos1: BTreeMap<Identifier, round1::SecretPackage> = BTreeMap::new();
    let mut paquetes1: BTreeMap<Identifier, round1::Package> = BTreeMap::new();
    for id in &ids {
        let fuente = entropia::fuente_verificada()?;
        let (secreto1, paquete1) = part1(id.frost()?, n, k, fuente)?;
        secretos1.insert(id.frost()?, secreto1);
        paquetes1.insert(id.frost()?, paquete1);
    }

    // --- Ronda 2: cada custodio combina los paquetes1 de los DEMÁS y emite un
    //     paquete2 dirigido a cada otro custodio. ---
    let mut secretos2: BTreeMap<Identifier, round2::SecretPackage> = BTreeMap::new();
    // buzon[destinatario] = { emisor -> paquete2 } recibidos por el destinatario.
    let mut buzon: BTreeMap<Identifier, BTreeMap<Identifier, round2::Package>> = BTreeMap::new();
    for id in &ids {
        let yo = id.frost()?;
        let secreto1 = secretos1
            .remove(&yo)
            .expect("el secreto1 del custodio debe existir");
        let ajenos1 = sin_propio(&paquetes1, &yo);
        let (secreto2, salientes) = part2(secreto1, &ajenos1)?;
        secretos2.insert(yo, secreto2);
        for (destinatario, paquete2) in salientes {
            buzon.entry(destinatario).or_default().insert(yo, paquete2);
        }
    }

    // --- Ronda 3: cada custodio deriva su KeyPackage y la clave de grupo. ---
    let mut shares = Vec::with_capacity(ids.len());
    let mut clave_grupo: Option<PublicKeyPackage> = None;
    for id in &ids {
        let yo = id.frost()?;
        let secreto2 = secretos2
            .get(&yo)
            .expect("el secreto2 del custodio debe existir");
        let ajenos1 = sin_propio(&paquetes1, &yo);
        let recibidos2 = buzon.remove(&yo).unwrap_or_default();
        let (key_package, public_key_package) = part3(secreto2, &ajenos1, &recibidos2)?;

        match &clave_grupo {
            None => clave_grupo = Some(public_key_package),
            Some(referencia)
                if referencia.verifying_key() != public_key_package.verifying_key() =>
            {
                return Err(ErrorDkg::ClaveDeGrupoDivergente);
            }
            Some(_) => {}
        }

        shares.push(ShareCustodio {
            id: *id,
            paquete: key_package,
        });
    }

    let clave_grupo = clave_grupo.ok_or(ErrorDkg::ClaveDeGrupoDivergente)?;
    Ok(ResultadoCeremonia {
        clave_grupo,
        shares,
    })
}

/// Devuelve una copia del mapa de paquetes sin la entrada del propio custodio,
/// tal como exige `part2`/`part3` (esperan los paquetes de los DEMÁS).
fn sin_propio<T: Clone>(
    mapa: &BTreeMap<Identifier, T>,
    propio: &Identifier,
) -> BTreeMap<Identifier, T> {
    mapa.iter()
        .filter(|(id, _)| *id != propio)
        .map(|(id, v)| (*id, v.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use frost_ed25519::VerifyingKey;

    #[test]
    fn ceremonia_3_de_2_produce_clave_de_grupo_de_32_bytes() {
        let resultado =
            ejecutar_ceremonia_local(3, 2).expect("la ceremonia 3-de-2 debe completarse");
        let clave = resultado
            .clave_grupo_bytes()
            .expect("la clave de grupo debe serializarse");
        assert_eq!(clave.len(), 32, "una clave de grupo ed25519 mide 32 bytes");
        assert!(clave.iter().any(|&b| b != 0), "la clave no debe ser nula");
    }

    #[test]
    fn todos_los_custodios_convergen_a_la_misma_clave_de_grupo() {
        let resultado = ejecutar_ceremonia_local(3, 2).unwrap();
        let esperada = resultado.clave_grupo().verifying_key();
        for share in resultado.shares() {
            assert_eq!(
                share.key_package().verifying_key(),
                esperada,
                "la clave de grupo embebida en cada share debe coincidir"
            );
        }
        assert_eq!(resultado.shares().len(), 3, "deben emitirse n=3 shares");
    }

    #[test]
    fn cada_custodio_recibe_una_share_distinta() {
        let resultado = ejecutar_ceremonia_local(3, 2).unwrap();
        let s0 = resultado.shares()[0]
            .key_package()
            .signing_share()
            .serialize();
        let s1 = resultado.shares()[1]
            .key_package()
            .signing_share()
            .serialize();
        assert_ne!(s0, s1, "ningún custodio debe tener la misma share secreta");
    }

    #[test]
    fn dos_ceremonias_producen_claves_de_grupo_distintas() {
        let a = ejecutar_ceremonia_local(3, 2)
            .unwrap()
            .clave_grupo_bytes()
            .unwrap();
        let b = ejecutar_ceremonia_local(3, 2)
            .unwrap()
            .clave_grupo_bytes()
            .unwrap();
        assert_ne!(a, b, "cada ceremonia debe generar una clave de grupo nueva");
    }

    #[test]
    fn la_clave_de_grupo_es_un_punto_ed25519_valido() {
        let resultado = ejecutar_ceremonia_local(5, 3).unwrap();
        let bytes = resultado.clave_grupo_bytes().unwrap();
        VerifyingKey::deserialize(&bytes)
            .expect("la clave de grupo debe ser un punto ed25519 deserializable");
    }

    #[test]
    fn parametros_invalidos_se_rechazan() {
        assert!(matches!(
            ejecutar_ceremonia_local(3, 1),
            Err(ErrorDkg::ParametrosInvalidos { .. })
        ));
        assert!(matches!(
            ejecutar_ceremonia_local(2, 3),
            Err(ErrorDkg::ParametrosInvalidos { .. })
        ));
    }
}
