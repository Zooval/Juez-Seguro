//! SEC-15 — Desanonimización por umbral (k-de-n auditores).
//!
//! Criterio de aceptación (SEC-15 / SEC-19):
//! > Dado un fallo emitido, cuando se requiera una auditoría autorizada mediante
//! > orden judicial superior, la identidad real del juez solo podrá revelarse si
//! > se alcanza un quórum criptográfico de k-de-n llaves de autoridades
//! > independientes. Ningún auditor individual podrá revelar la identidad.
//!
//! La firma de grupo (FROST) ya da **anonimato**: la firma agregada no revela qué
//! custodios firmaron. Este módulo añade la cara complementaria: el cliente, al
//! emitir, **cifra la identidad del juez** hacia una **clave de umbral de
//! auditoría** (k-de-n auditores), de modo que la identidad viaja en un campo
//! aparte del sobre y **solo** k auditores colaborando pueden recuperarla —ni los
//! DBAs ni el servidor, que nunca ven k shares.
//!
//! ## Esquema
//! ElGamal de umbral estilo ECIES sobre el grupo de Ed25519 (Ristretto-libre, en
//! el subgrupo de orden primo generado por el punto base):
//!   - **Clave de auditoría:** la misma ceremonia [`crate::dkg`] genera A = a·B,
//!     con `a` repartido en shares Shamir entre n auditores (ningún auditor tiene
//!     `a`). `A` es pública; cada auditor guarda su share `a_i`.
//!   - **Cifrado (cliente, solo con A pública):** se toma `r` aleatorio,
//!     `C1 = r·B`, punto compartido `S = r·A`; de `S` se deriva (SHA-512) una
//!     clave simétrica y se cifra la identidad con XChaCha20-Poly1305 (AEAD).
//!   - **Revelación (k auditores):** cada auditor aporta `P_i = a_i·C1`; el
//!     coordinador combina `S = Σ λ_i·P_i` (interpolación de Lagrange en 0) y
//!     obtiene `S = a·C1 = r·A`, deriva la clave y descifra. Con menos de k
//!     shares el punto reconstruido es incorrecto y el AEAD falla: nadie aprende
//!     la identidad.
//!
//! Regla §7.2 (cero criptografía casera): la aritmética de curva proviene de
//! `curve25519-dalek` (la misma que usa `frost-ed25519`), el AEAD de
//! `chacha20poly1305` y el hash de `sha2`. Aquí solo se compone el protocolo
//! (ElGamal + Lagrange), tal como contempla el plan SEC-15 para esta pieza.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

use crate::dkg::ShareCustodio;
use crate::entropia::{self, ErrorEntropia};

const TAMANO_PUNTO: usize = 32;
const TAMANO_NONCE: usize = 24;
/// Separador de dominio del KDF (evita reutilizar el punto compartido en otro
/// contexto criptográfico).
const SEPARADOR_KDF: &[u8] = b"juez-seguro/desanonimizacion/v1";

/// Error de la desanonimización por umbral.
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorDesanon {
    /// La clave de auditoría o un punto recibido no es un punto Ed25519 válido.
    PuntoInvalido,
    /// Una share de auditor no es un escalar canónico válido.
    ShareInvalida,
    /// La fuente de entropía no superó la verificación de SEC-09.
    Entropia(ErrorEntropia),
    /// El AEAD rechazó el texto cifrado: faltó quórum (k), las shares no
    /// corresponden a esta clave, o el ciphertext fue manipulado.
    DescifradoFallido,
    /// Se aportaron ordinales de auditor repetidos (la interpolación exige
    /// puntos distintos).
    OrdinalesRepetidos,
    /// No se aportó ninguna parte de descifrado.
    SinPartes,
    /// El blob serializado del cifrado no tiene el formato esperado.
    FormatoInvalido,
}

impl core::fmt::Display for ErrorDesanon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ErrorDesanon::PuntoInvalido => write!(f, "punto Ed25519 inválido"),
            ErrorDesanon::ShareInvalida => write!(f, "share de auditor inválida"),
            ErrorDesanon::Entropia(e) => write!(f, "no se pudo cifrar la identidad: {e}"),
            ErrorDesanon::DescifradoFallido => {
                write!(
                    f,
                    "descifrado fallido: quórum insuficiente o datos manipulados"
                )
            }
            ErrorDesanon::OrdinalesRepetidos => {
                write!(f, "las partes de descifrado tienen ordinales repetidos")
            }
            ErrorDesanon::SinPartes => write!(f, "no se aportó ninguna parte de descifrado"),
            ErrorDesanon::FormatoInvalido => {
                write!(f, "el cifrado de identidad tiene formato inválido")
            }
        }
    }
}

impl std::error::Error for ErrorDesanon {}

impl From<ErrorEntropia> for ErrorDesanon {
    fn from(e: ErrorEntropia) -> Self {
        ErrorDesanon::Entropia(e)
    }
}

/// Identidad del juez cifrada hacia la clave de umbral de auditoría.
///
/// Viaja en un campo aparte del `SobreFallo` (`cifrado_identidad`), nunca en
/// `documento_cifrado`. Su forma en alambre es `C1 (32) || nonce (24) || AEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CifradoIdentidad {
    c1: [u8; TAMANO_PUNTO],
    nonce: [u8; TAMANO_NONCE],
    texto_cifrado: Vec<u8>,
}

impl CifradoIdentidad {
    /// Serializa el cifrado a su forma en alambre para el campo del sobre.
    pub fn a_bytes(&self) -> Vec<u8> {
        let mut salida = Vec::with_capacity(TAMANO_PUNTO + TAMANO_NONCE + self.texto_cifrado.len());
        salida.extend_from_slice(&self.c1);
        salida.extend_from_slice(&self.nonce);
        salida.extend_from_slice(&self.texto_cifrado);
        salida
    }

    /// Reconstruye el cifrado desde su forma en alambre.
    pub fn desde_bytes(bytes: &[u8]) -> Result<Self, ErrorDesanon> {
        if bytes.len() < TAMANO_PUNTO + TAMANO_NONCE {
            return Err(ErrorDesanon::FormatoInvalido);
        }
        let mut c1 = [0u8; TAMANO_PUNTO];
        c1.copy_from_slice(&bytes[..TAMANO_PUNTO]);
        let mut nonce = [0u8; TAMANO_NONCE];
        nonce.copy_from_slice(&bytes[TAMANO_PUNTO..TAMANO_PUNTO + TAMANO_NONCE]);
        let texto_cifrado = bytes[TAMANO_PUNTO + TAMANO_NONCE..].to_vec();
        Ok(Self {
            c1,
            nonce,
            texto_cifrado,
        })
    }
}

/// Parte de descifrado aportada por un auditor: `P_i = a_i·C1`, junto con su
/// ordinal para la interpolación de Lagrange. No revela la share `a_i`.
#[derive(Debug, Clone)]
pub struct ParteDescifrado {
    ordinal: u16,
    punto: [u8; TAMANO_PUNTO],
}

/// Cifra `identidad` hacia la clave de umbral de auditoría `clave_auditoria`
/// (los 32 bytes de A = a·B, públicos). Solo requiere la clave pública: el
/// cliente puede ejecutarlo sin contacto con los auditores.
pub fn cifrar_identidad(
    clave_auditoria: &[u8],
    identidad: &[u8],
) -> Result<CifradoIdentidad, ErrorDesanon> {
    let a = punto_desde_bytes(clave_auditoria)?;

    let mut fuente = entropia::fuente_verificada()?;
    let r = Scalar::random(&mut fuente);
    let c1 = ED25519_BASEPOINT_POINT * r;
    let punto_compartido = a * r;
    let clave = derivar_clave(&punto_compartido);

    let mut nonce = [0u8; TAMANO_NONCE];
    entropia::FuenteEntropia::rellenar(&mut fuente, &mut nonce)?;

    let cifrador = XChaCha20Poly1305::new(&clave);
    let texto_cifrado = cifrador
        .encrypt(XNonce::from_slice(&nonce), identidad)
        .map_err(|_| ErrorDesanon::DescifradoFallido)?;

    Ok(CifradoIdentidad {
        c1: c1.compress().to_bytes(),
        nonce,
        texto_cifrado,
    })
}

/// Calcula la parte de descifrado de un auditor a partir de su share de la
/// ceremonia. La share secreta nunca abandona la función: solo se publica el
/// punto `P_i = a_i·C1`.
pub fn parte_descifrado(
    share: &ShareCustodio,
    cifrado: &CifradoIdentidad,
) -> Result<ParteDescifrado, ErrorDesanon> {
    let a_i = escalar_de_share(share)?;
    let c1 = punto_desde_bytes(&cifrado.c1)?;
    let punto = (c1 * a_i).compress().to_bytes();
    Ok(ParteDescifrado {
        ordinal: share.id().ordinal(),
        punto,
    })
}

/// Revela la identidad combinando las partes de k auditores mediante
/// interpolación de Lagrange en 0. Con menos de k partes (o partes ajenas a esta
/// clave) el AEAD falla y no se aprende nada (`DescifradoFallido`).
pub fn revelar_identidad(
    cifrado: &CifradoIdentidad,
    partes: &[ParteDescifrado],
) -> Result<Vec<u8>, ErrorDesanon> {
    if partes.is_empty() {
        return Err(ErrorDesanon::SinPartes);
    }
    let ordinales: Vec<u16> = partes.iter().map(|p| p.ordinal).collect();
    if tiene_repetidos(&ordinales) {
        return Err(ErrorDesanon::OrdinalesRepetidos);
    }

    // S = Σ λ_i · P_i  (interpolación de Lagrange en x=0).
    let mut punto_compartido = EdwardsPoint::default(); // identidad del grupo
    for parte in partes {
        let p_i = punto_desde_bytes(&parte.punto)?;
        let lambda = coeficiente_lagrange(parte.ordinal, &ordinales)?;
        punto_compartido += p_i * lambda;
    }

    let clave = derivar_clave(&punto_compartido);
    let cifrador = XChaCha20Poly1305::new(&clave);
    cifrador
        .decrypt(
            XNonce::from_slice(&cifrado.nonce),
            cifrado.texto_cifrado.as_ref(),
        )
        .map_err(|_| ErrorDesanon::DescifradoFallido)
}

/// Coeficiente de Lagrange del auditor `objetivo` evaluado en 0, sobre el
/// subconjunto `ordinales`: λ = ∏_{j≠objetivo} x_j / (x_j − x_objetivo).
fn coeficiente_lagrange(objetivo: u16, ordinales: &[u16]) -> Result<Scalar, ErrorDesanon> {
    let xi = Scalar::from(objetivo as u64);
    let mut numerador = Scalar::ONE;
    let mut denominador = Scalar::ONE;
    for &otro in ordinales {
        if otro == objetivo {
            continue;
        }
        let xj = Scalar::from(otro as u64);
        numerador *= xj;
        denominador *= xj - xi;
    }
    // El denominador es no nulo: los ordinales son distintos (verificado antes)
    // y menores que el orden del grupo, así que sus diferencias son invertibles.
    Ok(numerador * denominador.invert())
}

/// Deriva la clave simétrica del AEAD a partir del punto compartido (KDF
/// SHA-512 con separador de dominio).
fn derivar_clave(punto: &EdwardsPoint) -> Key {
    let mut h = Sha512::new();
    h.update(SEPARADOR_KDF);
    h.update(punto.compress().to_bytes());
    let salida = h.finalize();
    *Key::from_slice(&salida[..32])
}

fn punto_desde_bytes(bytes: &[u8]) -> Result<EdwardsPoint, ErrorDesanon> {
    let arr: [u8; TAMANO_PUNTO] = bytes.try_into().map_err(|_| ErrorDesanon::PuntoInvalido)?;
    CompressedEdwardsY(arr)
        .decompress()
        .ok_or(ErrorDesanon::PuntoInvalido)
}

fn escalar_de_share(share: &ShareCustodio) -> Result<Scalar, ErrorDesanon> {
    let bytes = share.key_package().signing_share().serialize();
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ErrorDesanon::ShareInvalida)?;
    Option::<Scalar>::from(Scalar::from_canonical_bytes(arr)).ok_or(ErrorDesanon::ShareInvalida)
}

fn tiene_repetidos(ordinales: &[u16]) -> bool {
    for (i, a) in ordinales.iter().enumerate() {
        if ordinales[i + 1..].contains(a) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::ejecutar_ceremonia_local;

    const IDENTIDAD: &[u8] = b"juez.azul@tribunal | cedula 1712345678";

    fn partes(
        ceremonia: &crate::dkg::ResultadoCeremonia,
        cifrado: &CifradoIdentidad,
        ords: &[usize],
    ) -> Vec<ParteDescifrado> {
        ords.iter()
            .map(|&i| parte_descifrado(&ceremonia.shares()[i], cifrado).unwrap())
            .collect()
    }

    #[test]
    fn k_auditores_recuperan_la_identidad() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();

        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        // Auditores 0 y 1 (de 3) colaboran.
        let revelada = revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &[0, 1])).unwrap();
        assert_eq!(
            revelada, IDENTIDAD,
            "k auditores deben recuperar la identidad"
        );
    }

    #[test]
    fn cualquier_subconjunto_de_k_auditores_funciona() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        for sub in [[0usize, 1], [0, 2], [1, 2]] {
            let revelada =
                revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &sub)).unwrap();
            assert_eq!(
                revelada, IDENTIDAD,
                "el subconjunto {sub:?} debe revelar la identidad"
            );
        }
    }

    #[test]
    fn menos_de_k_auditores_no_revelan_nada() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        // Un solo auditor: el punto reconstruido es incorrecto, el AEAD falla.
        let resultado = revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &[0]));
        assert_eq!(resultado, Err(ErrorDesanon::DescifradoFallido));
    }

    #[test]
    fn umbral_5_de_3_exige_tres_auditores() {
        let auditoria = ejecutar_ceremonia_local(5, 3).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        assert!(revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &[0, 4])).is_err());
        let revelada =
            revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &[0, 2, 4])).unwrap();
        assert_eq!(revelada, IDENTIDAD);
    }

    #[test]
    fn texto_cifrado_manipulado_se_rechaza() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let mut cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        let ultimo = cifrado.texto_cifrado.len() - 1;
        cifrado.texto_cifrado[ultimo] ^= 0x01;
        assert_eq!(
            revelar_identidad(&cifrado, &partes(&auditoria, &cifrado, &[0, 1])),
            Err(ErrorDesanon::DescifradoFallido)
        );
    }

    #[test]
    fn shares_de_otra_ceremonia_no_descifran() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let otra = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        // Partes calculadas con shares de OTRA ceremonia (otros auditores).
        let ajenas = partes(&otra, &cifrado, &[0, 1]);
        assert_eq!(
            revelar_identidad(&cifrado, &ajenas),
            Err(ErrorDesanon::DescifradoFallido)
        );
    }

    #[test]
    fn la_forma_en_alambre_va_y_vuelve() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        let bytes = cifrado.a_bytes();
        let reconstruido = CifradoIdentidad::desde_bytes(&bytes).unwrap();
        assert_eq!(cifrado, reconstruido);
        let revelada =
            revelar_identidad(&reconstruido, &partes(&auditoria, &cifrado, &[1, 2])).unwrap();
        assert_eq!(revelada, IDENTIDAD);
    }

    #[test]
    fn partes_repetidas_se_rechazan() {
        let auditoria = ejecutar_ceremonia_local(3, 2).unwrap();
        let clave = auditoria.clave_grupo_bytes().unwrap();
        let cifrado = cifrar_identidad(&clave, IDENTIDAD).unwrap();
        let una = parte_descifrado(&auditoria.shares()[0], &cifrado).unwrap();
        assert_eq!(
            revelar_identidad(&cifrado, &[una.clone(), una]),
            Err(ErrorDesanon::OrdinalesRepetidos)
        );
    }
}
