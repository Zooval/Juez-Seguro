// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

/// SEC-09: verifica que la fuente de entropía del sistema esté disponible y sana
/// antes de cualquier operación criptográfica. Cancela (devuelve error) si no.
#[tauri::command]
fn verificar_entropia() -> Result<(), String> {
    seguridad::entropia::fuente_verificada()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// SEC-08 / SEC-11: genera localmente el par de claves del magistrado y devuelve
/// la clave pública en hexadecimal para registrarla en el Padrón. La clave
/// privada nunca sale del cliente y se sobreescribe en memoria al destruirse
/// `ParDeClaves`.
#[tauri::command]
fn generar_par_de_claves() -> Result<String, String> {
    let par = seguridad::claves::ParDeClaves::generar().map_err(|e| e.to_string())?;
    let publica = par.clave_publica_registrable().map_err(|e| e.to_string())?;
    Ok(publica.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            greet,
            verificar_entropia,
            generar_par_de_claves
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
