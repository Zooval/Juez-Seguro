//! Herramienta de ceremonia DKG (SEC-15) — reemplazo umbral del firmado
//! provisional `cmd/firmar`.
//!
//! Ejecuta una ceremonia DKG k-de-n entre los custodios del tribunal, deriva la
//! **clave de grupo** y firma un documento de forma colaborativa (k custodios)
//! produciendo un `SobreFallo` idéntico en formato al que consume el gateway.
//! La firma agregada es una firma Ed25519 RFC 8032, de modo que el validador y
//! la persistencia la verifican **sin cambios** contra la clave de grupo.
//!
//! Salida:
//!   - **stderr:** la clave de grupo en hex, para configurar `TRIBUNAL_CLAVE_PUBLICA`
//!     en el validador y la persistencia (reconfiguración «solo al final»).
//!   - **stdout:** el `SobreFallo` en JSON, listo para `POST /fallos`.
//!
//! Uso:
//!   `ceremonia-dkg --doc "RESOLUCION 042/2026: ha lugar." --n 3 --k 2 --firmantes 1,2`
//!   `ceremonia-dkg --doc "..." --identidad "juez.azul@tribunal | cedula 1712345678"`
//!
//! Con `--identidad`, el sobre incluye además el campo `cifrado_identidad`
//! (SEC-15 desanonimización): la identidad del juez cifrada hacia una clave de
//! umbral de auditoría k-de-n independiente. Ver la ceremonia de revelación en
//! `crates/seguridad/examples/revelar_identidad.rs`.
//!
//! Las shares (`KeyPackage`) viven solo en memoria durante la ceremonia y se
//! sobreescriben al terminar (SEC-08/11). En una ceremonia real cada custodio
//! corre su parte en su propio proceso y los paquetes viajan por canal mTLS;
//! aquí se ejecuta localmente para desarrollo, pruebas y demostración del e2e.

use std::process::exit;

use base64::Engine;
use seguridad::desanonimizacion::cifrar_identidad;
use seguridad::dkg::{ejecutar_ceremonia_local, IdCustodio};
use seguridad::firma_umbral::firmar_con_umbral;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

struct Opciones {
    documento: String,
    n: u16,
    k: u16,
    firmantes: Vec<u16>,
    identidad: Option<String>,
}

fn main() {
    let opciones = match parsear_argumentos() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ceremonia-dkg: {e}");
            exit(2);
        }
    };

    if let Err(e) = ejecutar(opciones) {
        eprintln!("ceremonia-dkg: {e}");
        exit(1);
    }
}

fn ejecutar(opciones: Opciones) -> Result<(), String> {
    // 1. Ceremonia DKG: deriva la clave de grupo sin que ningún custodio posea
    //    la clave completa (SEC-15).
    let ceremonia = ejecutar_ceremonia_local(opciones.n, opciones.k).map_err(|e| e.to_string())?;
    let clave_grupo = ceremonia.clave_grupo_bytes().map_err(|e| e.to_string())?;

    eprintln!(
        "# Ceremonia DKG {}-de-{} completada.",
        opciones.k, opciones.n
    );
    eprintln!("# Clave de grupo del tribunal. Configúrela en validador y persistencia:");
    eprintln!(
        "#   $env:TRIBUNAL_CLAVE_PUBLICA=\"{}\"",
        a_hex(&clave_grupo)
    );

    // 2. Firma de umbral del documento por k custodios (SEC-10/15/16).
    let firmantes: Vec<IdCustodio> = opciones
        .firmantes
        .iter()
        .map(|o| IdCustodio::nuevo(*o))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let documento = opciones.documento.as_bytes();
    let firma = firmar_con_umbral(&ceremonia, &firmantes, documento).map_err(|e| e.to_string())?;

    // 3. SEC-15 desanonimización: si se indicó una identidad, se ejecuta una
    //    SEGUNDA ceremonia DKG para la clave de umbral de AUDITORÍA y se cifra la
    //    identidad del juez hacia ella. Solo k auditores colaborando podrán
    //    revelarla; el backend nunca la descifra. La clave de auditoría es
    //    distinta e independiente de la clave de firma del tribunal.
    let cifrado_identidad = match &opciones.identidad {
        Some(identidad) => {
            let auditoria =
                ejecutar_ceremonia_local(opciones.n, opciones.k).map_err(|e| e.to_string())?;
            let clave_auditoria = auditoria.clave_grupo_bytes().map_err(|e| e.to_string())?;
            eprintln!("# Clave de umbral de AUDITORÍA (para revelación k-de-n):");
            eprintln!("#   {}", a_hex(&clave_auditoria));
            let cifrado = cifrar_identidad(&clave_auditoria, identidad.as_bytes())
                .map_err(|e| e.to_string())?;
            Some(cifrado.a_bytes())
        }
        None => None,
    };

    // 4. Armado del SobreFallo en el formato del contrato Go.
    let nonce = uuid::Uuid::now_v7().to_string();
    let emitido_en = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|e| e.to_string())?;
    let mut sobre = serde_json::json!({
        "nonce": nonce,
        "emitido_en": emitido_en,
        "documento_cifrado": b64(documento),
        "firma_grupo": b64(&firma),
        "clave_publica_tribunal": b64(&clave_grupo),
    });
    if let Some(cifrado) = &cifrado_identidad {
        sobre["cifrado_identidad"] = serde_json::Value::String(b64(cifrado));
    }
    println!(
        "{}",
        serde_json::to_string(&sobre).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn parsear_argumentos() -> Result<Opciones, String> {
    let mut documento = String::from("RESOLUCION 042/2026: ha lugar al recurso.");
    let mut n: u16 = 3;
    let mut k: u16 = 2;
    let mut firmantes: Option<Vec<u16>> = None;
    let mut identidad: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--doc" => documento = siguiente(&mut args, "--doc")?,
            "--identidad" => identidad = Some(siguiente(&mut args, "--identidad")?),
            "--n" => {
                n = siguiente(&mut args, "--n")?
                    .parse()
                    .map_err(|_| "--n inválido")?
            }
            "--k" => {
                k = siguiente(&mut args, "--k")?
                    .parse()
                    .map_err(|_| "--k inválido")?
            }
            "--firmantes" => {
                let lista = siguiente(&mut args, "--firmantes")?;
                firmantes = Some(
                    lista
                        .split(',')
                        .map(|s| s.trim().parse::<u16>().map_err(|_| "--firmantes inválido"))
                        .collect::<Result<_, _>>()?,
                );
            }
            otro => return Err(format!("argumento desconocido: {otro}")),
        }
    }

    // Por defecto firman los primeros k custodios.
    let firmantes = firmantes.unwrap_or_else(|| (1..=k).collect());
    Ok(Opciones {
        documento,
        n,
        k,
        firmantes,
        identidad,
    })
}

fn siguiente(args: &mut impl Iterator<Item = String>, bandera: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("falta el valor de {bandera}"))
}

fn a_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
