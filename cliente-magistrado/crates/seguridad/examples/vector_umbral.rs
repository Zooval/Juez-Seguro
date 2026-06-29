//! Generador del vector real de firma de umbral k-de-n para la prueba de
//! compatibilidad entre lenguajes (Rust → Go) de SEC-15.
//!
//! Ejecuta una ceremonia DKG 3-de-2, firma con 2 custodios el mensaje de prueba
//! y emite en hex la clave de grupo, el mensaje y la firma agregada. Esos tres
//! valores se incrustan en `internal/crypto/firma_grupo_umbral_vector_test.go`
//! para demostrar que el validador Go acepta la firma de umbral SIN cambios.
//!
//! Uso: `cargo run --example vector_umbral`

use seguridad::dkg::{ejecutar_ceremonia_local, IdCustodio};
use seguridad::firma_umbral::firmar_con_umbral;

const MENSAJE: &[u8] = b"fallo judicial 042/2026";

fn main() {
    let ceremonia = ejecutar_ceremonia_local(3, 2).expect("la ceremonia 3-de-2 debe completarse");
    let firmantes = vec![IdCustodio::nuevo(1).unwrap(), IdCustodio::nuevo(2).unwrap()];
    let firma =
        firmar_con_umbral(&ceremonia, &firmantes, MENSAJE).expect("la firma debe agregarse");
    let clave = ceremonia
        .clave_grupo_bytes()
        .expect("clave de grupo serializable");

    println!("clave_grupo: {}", a_hex(&clave));
    println!("mensaje:     {}", a_hex(MENSAJE));
    println!("firma:       {}", a_hex(&firma));
}

fn a_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
