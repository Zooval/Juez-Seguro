//! Demostración de la ceremonia de revelación por umbral (SEC-15).
//!
//! Ejecuta el flujo completo de desanonimización:
//!   1. Se genera la clave de umbral de auditoría con una ceremonia DKG k-de-n.
//!   2. El cliente cifra la identidad del juez hacia esa clave (solo con la
//!      parte pública).
//!   3. k auditores aportan su parte de descifrado y revelan la identidad.
//!   4. Se comprueba que k-1 auditores NO pueden revelarla.
//!
//! Uso: `cargo run --example revelar_identidad`

use seguridad::desanonimizacion::{cifrar_identidad, parte_descifrado, revelar_identidad};
use seguridad::dkg::ejecutar_ceremonia_local;

const IDENTIDAD: &[u8] = b"juez.azul@tribunal | cedula 1712345678";

fn main() {
    // n=3 auditores, umbral k=2.
    let auditoria = ejecutar_ceremonia_local(3, 2).expect("ceremonia de auditoría");
    let clave_auditoria = auditoria.clave_grupo_bytes().expect("clave de auditoría");
    println!("Clave de umbral de auditoría: {}", a_hex(&clave_auditoria));

    // El cliente cifra la identidad (solo necesita la clave pública).
    let cifrado = cifrar_identidad(&clave_auditoria, IDENTIDAD).expect("cifrado de identidad");
    println!(
        "Identidad cifrada ({} bytes en alambre).",
        cifrado.a_bytes().len()
    );

    // k=2 auditores (0 y 2) colaboran y revelan.
    let partes = vec![
        parte_descifrado(&auditoria.shares()[0], &cifrado).unwrap(),
        parte_descifrado(&auditoria.shares()[2], &cifrado).unwrap(),
    ];
    let revelada = revelar_identidad(&cifrado, &partes).expect("k auditores deben revelar");
    println!(
        "Identidad revelada por 2 auditores: {}",
        String::from_utf8_lossy(&revelada)
    );
    assert_eq!(revelada, IDENTIDAD);

    // Un solo auditor no alcanza el quórum: el AEAD falla.
    let una = vec![parte_descifrado(&auditoria.shares()[0], &cifrado).unwrap()];
    assert!(
        revelar_identidad(&cifrado, &una).is_err(),
        "un solo auditor NO debe poder revelar la identidad"
    );
    println!("Con un solo auditor la revelación falla (quórum insuficiente). OK.");
}

fn a_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
