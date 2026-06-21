use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use seguridad::claves::ParDeClaves;
use seguridad::entropia;
use seguridad::sesion::{autorizar_accion, Sesion};

/// Duración de una sesión del magistrado: 30 minutos.
const DURACION_SESION_MS: u64 = 30 * 60 * 1000;

/// Sesión abierta: la credencial temporal (SEC-03) y el par de claves de
/// identidad generado al activarla (SEC-08). Al cerrarse, `ParDeClaves` se
/// destruye y la clave privada se purga de memoria (SEC-11).
struct SesionActiva {
    sesion: Sesion,
    claves: ParDeClaves,
}

/// Estado del cliente: a lo sumo una sesión activa, protegida para concurrencia.
#[derive(Default)]
struct EstadoCliente(Mutex<Option<SesionActiva>>);

#[derive(serde::Serialize)]
struct VistaSesion {
    activa: bool,
    sujeto: String,
}

fn ahora_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn a_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SEC-09: verifica que la fuente de entropía del sistema esté sana.
#[tauri::command]
fn verificar_entropia() -> Result<(), String> {
    entropia::fuente_verificada().map(|_| ()).map_err(|e| e.to_string())
}

/// SEC-03/08: inicia sesión generando localmente el par de claves del magistrado
/// y devuelve la clave pública (hex) para registrarla en el Padrón. La privada
/// nunca sale del cliente.
#[tauri::command]
fn iniciar_sesion(sujeto: String, estado: tauri::State<EstadoCliente>) -> Result<String, String> {
    if sujeto.trim().is_empty() {
        return Err("indique el identificador del magistrado".into());
    }
    let claves = ParDeClaves::generar().map_err(|e| e.to_string())?;
    let publica = claves.clave_publica_registrable().map_err(|e| e.to_string())?;
    *estado.0.lock().unwrap() = Some(SesionActiva {
        sesion: Sesion::nueva(sujeto, ahora_ms(), DURACION_SESION_MS),
        claves,
    });
    Ok(a_hex(&publica))
}

/// SEC-11: cierra la sesión; al soltar `ParDeClaves` la clave privada se purga.
#[tauri::command]
fn cerrar_sesion(estado: tauri::State<EstadoCliente>) {
    *estado.0.lock().unwrap() = None;
}

/// Estado actual de la sesión, para que la UI bloquee o habilite acciones.
#[tauri::command]
fn estado_sesion(estado: tauri::State<EstadoCliente>) -> VistaSesion {
    let guard = estado.0.lock().unwrap();
    match guard.as_ref() {
        Some(a) if a.sesion.esta_activa(ahora_ms()) => VistaSesion {
            activa: true,
            sujeto: a.sesion.sujeto().to_string(),
        },
        _ => VistaSesion {
            activa: false,
            sujeto: String::new(),
        },
    }
}

/// SEC-03: acción crítica (firmar un fallo). Se rechaza si no hay sesión activa o
/// si expiró; solo entonces se firma el documento con la clave del magistrado.
#[tauri::command]
fn firmar_fallo(documento: String, estado: tauri::State<EstadoCliente>) -> Result<String, String> {
    let guard = estado.0.lock().unwrap();
    let activa = guard.as_ref();
    autorizar_accion(activa.map(|a| &a.sesion), ahora_ms()).map_err(|e| e.to_string())?;

    let activa = activa.expect("autorizar_accion garantiza la sesión");
    let mut fuente = entropia::fuente_verificada().map_err(|e| e.to_string())?;
    let firma = activa.claves.clave_firma().sign(&mut fuente, documento.as_bytes());
    let bytes = firma.serialize().map_err(|e| e.to_string())?;
    Ok(a_hex(&bytes))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(EstadoCliente::default())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            verificar_entropia,
            iniciar_sesion,
            cerrar_sesion,
            estado_sesion,
            firmar_fallo
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
