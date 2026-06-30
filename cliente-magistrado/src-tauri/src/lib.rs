use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use seguridad::claves::ParDeClaves;
use seguridad::entropia;
use seguridad::jitter::VentanaJitter;
use seguridad::outbox::{obtener_o_crear, sincronizar, AlmacenOutbox, EntradaOutbox};
use seguridad::saneamiento::{auditar, sanear, ClaseMetadato, ContextoEmision};
use seguridad::sesion::{autorizar_accion, Sesion};
use tauri::Manager;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use outbox_sqlcipher::OutboxSqlCipher;

use crate::boveda::BovedaKeyring;
use crate::transmisor::TransmisorHttpGateway;

mod boveda;
mod transmisor;

/// Duración de una sesión del magistrado: 30 minutos.
const DURACION_SESION_MS: u64 = 30 * 60 * 1000;

/// Etiquetas con las que el SO custodia la clave maestra del outbox (SEC-29).
const BOVEDA_SERVICIO: &str = "com.juezseguro.cliente.outbox";
const BOVEDA_CUENTA: &str = "clave-maestra";

/// URL del gateway por defecto (desarrollo). Configurable por entorno para
/// apuntar al despliegue real tras Traefik (mTLS).
const GATEWAY_POR_DEFECTO: &str = "http://127.0.0.1:8080";

/// Tope de sobres drenados por ciclo de sincronización.
const LOTE_SINCRONIZACION: usize = 50;

/// Ventana de jitter por defecto (SEC-14), en milisegundos. Configurable por
/// entorno (`JUEZ_JITTER_MIN_MS`/`JUEZ_JITTER_MAX_MS`). Debe quedar dentro de la
/// ventana anti-replay del backend (10 min) para que el sobre diferido se acepte.
const JITTER_MIN_POR_DEFECTO: u64 = 1_000;
const JITTER_MAX_POR_DEFECTO: u64 = 10_000;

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

/// Estado de la cola local cifrada (SEC-29). El almacén se inicializa en `setup`
/// (necesita el directorio de datos de la app y la clave de la bóveda del SO).
struct EstadoOutbox {
    almacen: Mutex<Option<Arc<OutboxSqlCipher>>>,
    base_gateway: String,
    /// Ventana de jitter aplicada a cada transmisión (SEC-14).
    jitter: VentanaJitter,
    /// `true` mientras un hilo de transmisión está programado o en curso, para
    /// no drenar la cola en paralelo (evita reenviar dos veces el mismo sobre).
    flush_ocupado: Arc<AtomicBool>,
}

impl EstadoOutbox {
    fn almacen(&self) -> Result<Arc<OutboxSqlCipher>, String> {
        self.almacen
            .lock()
            .map_err(|_| "estado de la cola inconsistente".to_string())?
            .clone()
            .ok_or_else(|| "la cola local cifrada no está disponible".to_string())
    }
}

/// SEC-14/29: programa la transmisión diferida de la cola. Tras un retraso
/// aleatorio (jitter) que oculta a un observador de red el momento de emisión, un
/// hilo en segundo plano drena la cola contra el gateway. La app no se bloquea: el
/// fallo ya está encolado cifrado. Devuelve `false` si ya había una transmisión
/// programada (se evita drenar en paralelo y reenviar el mismo sobre).
fn programar_flush(outbox: &EstadoOutbox, sujeto: String) -> Result<bool, String> {
    if outbox.flush_ocupado.swap(true, Ordering::AcqRel) {
        return Ok(false);
    }
    let almacen = match outbox.almacen() {
        Ok(a) => a,
        Err(e) => {
            outbox.flush_ocupado.store(false, Ordering::Release);
            return Err(e);
        }
    };
    let base = outbox.base_gateway.clone();
    let jitter = outbox.jitter;
    let ocupado = outbox.flush_ocupado.clone();
    std::thread::spawn(move || {
        // Si la entropía no está sana no se transmite con un retraso predecible:
        // se recurre al mínimo de la ventana como reserva conservadora.
        let retraso = jitter
            .retraso_del_sistema()
            .unwrap_or_else(|_| Duration::from_millis(jitter.min_ms()));
        std::thread::sleep(retraso);
        let transmisor = TransmisorHttpGateway::nuevo(&base, &sujeto);
        let _ = sincronizar(
            almacen.as_ref(),
            &transmisor,
            ahora_ms(),
            LOTE_SINCRONIZACION,
        );
        ocupado.store(false, Ordering::Release);
    });
    Ok(true)
}

fn env_u64(clave: &str, por_defecto: u64) -> u64 {
    std::env::var(clave)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(por_defecto)
}

#[derive(serde::Serialize)]
struct VistaSesion {
    activa: bool,
    sujeto: String,
}

/// Resultado de emitir un fallo: queda siempre encolado de forma cifrada y la
/// transmisión se programa con jitter (SEC-14), nunca de forma inmediata.
#[derive(serde::Serialize)]
struct RespuestaEmision {
    nonce: String,
    encolado: bool,
    /// SEC-14: `true` si esta llamada programó la transmisión diferida.
    programado: bool,
    detalle: String,
    /// SEC-27: clases de metadatos eliminadas del documento antes de almacenarlo.
    metadatos_removidos: Vec<String>,
}

/// Resultado de programar una transmisión diferida de la cola (SEC-14/29).
#[derive(serde::Serialize)]
struct VistaProgramacion {
    programado: bool,
    detalle: String,
}

/// Vista previa del saneamiento (SEC-27): el texto publicable y qué se eliminó.
#[derive(serde::Serialize)]
struct VistaSaneamiento {
    texto: String,
    removidos: Vec<String>,
}

fn nombres_clases(clases: &[ClaseMetadato]) -> Vec<String> {
    clases.iter().map(|c| c.como_texto().to_string()).collect()
}

fn ahora_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn ahora_rfc3339() -> Result<String, String> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|e| e.to_string())
}

fn a_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// SEC-09: verifica que la fuente de entropía del sistema esté sana.
#[tauri::command]
fn verificar_entropia() -> Result<(), String> {
    entropia::fuente_verificada()
        .map(|_| ())
        .map_err(|e| e.to_string())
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
    let publica = claves
        .clave_publica_registrable()
        .map_err(|e| e.to_string())?;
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

/// Credencial de sesión del gateway (SEC-04), reenviada en cada consulta.
#[derive(serde::Serialize, serde::Deserialize)]
struct TokenSesionCliente {
    sujeto: String,
    nonce: String,
    firma: String,
}

/// Resumen de un expediente asignado, tal como lo devuelve el gateway
/// (`POST /mis-expedientes`). Solo metadatos del caso; sin identidad del juez.
#[derive(serde::Serialize, serde::Deserialize)]
struct ExpedienteResumen {
    id: String,
    numero: String,
    tipo: String,
    procesado: String,
    estado: String,
}

/// SEC-06: lista los expedientes asignados al magistrado de la sesión activa.
/// Pide una credencial fresca al gateway (`/identificacion`) y consulta
/// `/mis-expedientes`; el backend filtra por asignación y nivel. Solo se ejecuta
/// con sesión activa (SEC-03).
#[tauri::command]
fn listar_mis_expedientes(
    estado: tauri::State<EstadoCliente>,
    outbox: tauri::State<EstadoOutbox>,
) -> Result<Vec<ExpedienteResumen>, String> {
    let sujeto = {
        let guard = estado.0.lock().unwrap();
        let activa = guard.as_ref().ok_or("no hay sesión activa")?;
        if !activa.sesion.esta_activa(ahora_ms()) {
            return Err("la sesión expiró; vuelva a iniciar sesión".into());
        }
        activa.sesion.sujeto().to_string()
    };

    let base = outbox.base_gateway.clone();
    let agente = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .build();

    let token: TokenSesionCliente = agente
        .post(&format!("{base}/identificacion"))
        .send_json(serde_json::json!({ "identificador": sujeto }))
        .map_err(|e| format!("no se pudo identificar ante el gateway: {e}"))?
        .into_json()
        .map_err(|e| format!("respuesta de sesión ilegible: {e}"))?;

    let lista: Vec<ExpedienteResumen> = agente
        .post(&format!("{base}/mis-expedientes"))
        .send_json(serde_json::json!({ "sesion": token }))
        .map_err(|e| format!("no se pudieron consultar los expedientes: {e}"))?
        .into_json()
        .map_err(|e| format!("respuesta de expedientes ilegible: {e}"))?;

    Ok(lista)
}

/// Detalle de un expediente que el juez revisa antes de dictar (modelo COIP).
/// Sin identidad del juez (anonimato).
#[derive(serde::Serialize, serde::Deserialize)]
struct ExpedienteDetalle {
    id: String,
    numero: String,
    tipo: String,
    delito: String,
    fiscalia: String,
    procesado: String,
    defensor: String,
    victima: String,
    acusacion: String,
    hechos: String,
    pruebas: Vec<String>,
    estado: String,
}

/// SEC-06: obtiene el detalle de un expediente asignado para que el juez revise
/// los cargos, la acusación, las partes y las pruebas antes de dictar sentencia.
/// El backend aplica el control de acceso (asignación y nivel).
#[tauri::command]
fn obtener_expediente(
    id: String,
    estado: tauri::State<EstadoCliente>,
    outbox: tauri::State<EstadoOutbox>,
) -> Result<ExpedienteDetalle, String> {
    let sujeto = {
        let guard = estado.0.lock().unwrap();
        let activa = guard.as_ref().ok_or("no hay sesión activa")?;
        if !activa.sesion.esta_activa(ahora_ms()) {
            return Err("la sesión expiró; vuelva a iniciar sesión".into());
        }
        activa.sesion.sujeto().to_string()
    };

    let base = outbox.base_gateway.clone();
    let agente = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .build();

    let token: TokenSesionCliente = agente
        .post(&format!("{base}/identificacion"))
        .send_json(serde_json::json!({ "identificador": sujeto }))
        .map_err(|e| format!("no se pudo identificar ante el gateway: {e}"))?
        .into_json()
        .map_err(|e| format!("respuesta de sesión ilegible: {e}"))?;

    agente
        .post(&format!("{base}/expediente"))
        .send_json(serde_json::json!({ "sesion": token, "id": id }))
        .map_err(|e| format!("no se pudo obtener el expediente: {e}"))?
        .into_json()
        .map_err(|e| format!("respuesta del expediente ilegible: {e}"))
}

/// SEC-03: acción crítica (firmar un fallo). Se rechaza si no hay sesión activa o
/// si expiró; solo entonces se firma el documento con la clave del magistrado.
/// Devuelve la firma en hex (primitiva de firma; la emisión real usa
/// [`emitir_fallo`]).
#[tauri::command]
fn firmar_fallo(documento: String, estado: tauri::State<EstadoCliente>) -> Result<String, String> {
    let guard = estado.0.lock().unwrap();
    let activa = guard.as_ref();
    autorizar_accion(activa.map(|a| &a.sesion), ahora_ms()).map_err(|e| e.to_string())?;

    let activa = activa.expect("autorizar_accion garantiza la sesión");
    let mut fuente = entropia::fuente_verificada().map_err(|e| e.to_string())?;
    let firma = activa
        .claves
        .clave_firma()
        .sign(&mut fuente, documento.as_bytes());
    let bytes = firma.serialize().map_err(|e| e.to_string())?;
    Ok(a_hex(&bytes))
}

/// SEC-29: emite un fallo. Lo firma (SEC-03/10 provisional), lo arma como
/// `SobreFallo` y lo **encola siempre cifrado** en la cola local (resiliencia a
/// red intermitente). Acto seguido intenta transmitirlo; el ACK del backend lo
/// purga de la cola. Si la red falla, el sobre queda a la espera de un
/// `sincronizar_outbox` posterior, sin necesidad de re-firmarlo.
#[tauri::command]
fn emitir_fallo(
    documento: String,
    estado: tauri::State<EstadoCliente>,
    outbox: tauri::State<EstadoOutbox>,
) -> Result<RespuestaEmision, String> {
    // 1. Saneamiento (SEC-27) + firma (SEC-03/10) bajo el gating de sesión. El
    //    documento se depura de metadatos ANTES de firmarse, de modo que la firma
    //    y todo lo que se almacena cubren únicamente el texto publicable. Se falla
    //    cerrado: si tras sanear aún se detecta algún metadato, no se publica.
    let (firma_bytes, pubkey_bytes, sujeto, documento_publicable, metadatos_removidos) = {
        let guard = estado.0.lock().unwrap();
        let activa = guard.as_ref();
        autorizar_accion(activa.map(|a| &a.sesion), ahora_ms()).map_err(|e| e.to_string())?;
        let activa = activa.expect("autorizar_accion garantiza la sesión");
        let sujeto = activa.sesion.sujeto().to_string();

        let saneo = sanear(&documento, &ContextoEmision::del_autor(sujeto.clone()));
        let residual = auditar(&saneo.texto);
        if !residual.is_empty() {
            return Err(format!(
                "no se pudo publicar: persisten metadatos ({}) tras el saneamiento",
                nombres_clases(&residual).join(", ")
            ));
        }

        let mut fuente = entropia::fuente_verificada().map_err(|e| e.to_string())?;
        let firma = activa
            .claves
            .clave_firma()
            .sign(&mut fuente, saneo.texto.as_bytes());
        (
            firma.serialize().map_err(|e| e.to_string())?,
            activa
                .claves
                .clave_publica_registrable()
                .map_err(|e| e.to_string())?,
            sujeto,
            saneo.texto,
            nombres_clases(&saneo.removidos),
        )
    };

    // 2. Armado del SobreFallo en el formato del contrato Go (campos []byte en
    //    base64). La firma cubre el documento saneado; nonce y emitido_en quedan
    //    fuera de la firma.
    let nonce = uuid::Uuid::now_v7().to_string();
    let sobre = serde_json::json!({
        "nonce": nonce,
        "emitido_en": ahora_rfc3339()?,
        "documento_cifrado": b64(documento_publicable.as_bytes()),
        "firma_grupo": b64(&firma_bytes),
        "clave_publica_tribunal": b64(&pubkey_bytes),
    });
    let sobre_bytes = serde_json::to_vec(&sobre).map_err(|e| e.to_string())?;

    // 3. Encolado cifrado (SEC-29): el documento queda a salvo en disco aunque la
    //    red esté caída.
    let almacen = outbox.almacen()?;
    almacen
        .encolar(&EntradaOutbox::nueva(&nonce, sobre_bytes, ahora_ms()))
        .map_err(|e| e.to_string())?;

    // 4. SEC-14: la transmisión NO es inmediata. Se programa con un retraso
    //    aleatorio (jitter) en un hilo en segundo plano, de modo que un observador
    //    de red no pueda correlacionar el instante de emisión con el del envío. El
    //    fallo ya quedó encolado cifrado, así que la app responde de inmediato.
    let programado = programar_flush(&outbox, sujeto)?;
    let detalle = if programado {
        "encolado cifrado; transmisión programada con retraso aleatorio (jitter)".to_string()
    } else {
        "encolado cifrado; una transmisión ya en curso lo incluirá".to_string()
    };

    Ok(RespuestaEmision {
        nonce,
        encolado: true,
        programado,
        detalle,
        metadatos_removidos,
    })
}

/// SEC-27: vista previa del saneamiento sin emitir. Permite al magistrado revisar
/// qué metadatos se eliminarán antes de publicar el fallo. No requiere sesión
/// activa; si la hay, también depura la identidad del autor.
#[tauri::command]
fn previsualizar_saneamiento(
    documento: String,
    estado: tauri::State<EstadoCliente>,
) -> VistaSaneamiento {
    let contexto = {
        let guard = estado.0.lock().unwrap();
        match guard.as_ref() {
            Some(a) => ContextoEmision::del_autor(a.sesion.sujeto().to_string()),
            None => ContextoEmision::default(),
        }
    };
    let saneo = sanear(&documento, &contexto);
    VistaSaneamiento {
        texto: saneo.texto,
        removidos: nombres_clases(&saneo.removidos),
    }
}

/// SEC-29/14: reintenta transmitir los sobres pendientes (restauración de red),
/// también con jitter y en segundo plano. Requiere sesión activa para obtener
/// credenciales frescas del gateway.
#[tauri::command]
fn sincronizar_outbox(
    estado: tauri::State<EstadoCliente>,
    outbox: tauri::State<EstadoOutbox>,
) -> Result<VistaProgramacion, String> {
    let sujeto = {
        let guard = estado.0.lock().unwrap();
        match guard.as_ref() {
            Some(a) if a.sesion.esta_activa(ahora_ms()) => a.sesion.sujeto().to_string(),
            _ => return Err("inicie sesión para sincronizar la cola".into()),
        }
    };
    let programado = programar_flush(&outbox, sujeto)?;
    Ok(VistaProgramacion {
        programado,
        detalle: if programado {
            "transmisión programada con retraso aleatorio (jitter)".into()
        } else {
            "ya hay una transmisión en curso".into()
        },
    })
}

/// SEC-29: número de sobres aún pendientes de entrega en la cola local.
#[tauri::command]
fn pendientes_outbox(outbox: tauri::State<EstadoOutbox>) -> Result<usize, String> {
    let almacen = outbox.almacen()?;
    almacen
        .pendientes(10_000)
        .map(|v| v.len())
        .map_err(|e| e.to_string())
}

/// Entrada de la bandeja de envío, en términos que el juez entiende: el número
/// de causa, el folio y el estado de la entrega. No expone el sobre crudo.
#[derive(serde::Serialize)]
struct EntradaCola {
    folio: String,
    expediente: String,
    estado: String,
    intentos: u32,
}

/// SEC-29: lista las sentencias en la cola local con su detalle (folio, número de
/// expediente y estado), para que el juez vea qué está pendiente de envío y no
/// solo un conteo.
#[tauri::command]
fn listar_outbox(outbox: tauri::State<EstadoOutbox>) -> Result<Vec<EntradaCola>, String> {
    let almacen = outbox.almacen()?;
    let entradas = almacen.pendientes(10_000).map_err(|e| e.to_string())?;
    Ok(entradas
        .into_iter()
        .map(|e| EntradaCola {
            expediente: expediente_de_sobre(&e.sobre).unwrap_or_else(|| "—".to_string()),
            folio: e.nonce,
            estado: e.estado.como_texto().to_string(),
            intentos: e.intentos,
        })
        .collect())
}

/// Extrae el número de expediente del sobre encolado: `SobreFallo` →
/// `documento_cifrado` (base64) → `SentenciaPenal` → `numero_expediente`. Es
/// mejor esfuerzo: si el sobre no se puede leer, devuelve None.
fn expediente_de_sobre(sobre: &[u8]) -> Option<String> {
    let sobre_json: serde_json::Value = serde_json::from_slice(sobre).ok()?;
    let doc_b64 = sobre_json.get("documento_cifrado")?.as_str()?;
    let doc = base64::engine::general_purpose::STANDARD
        .decode(doc_b64)
        .ok()?;
    let sentencia: serde_json::Value = serde_json::from_slice(&doc).ok()?;
    sentencia
        .get("numero_expediente")?
        .as_str()
        .map(|s| s.to_string())
}

/// Inicializa la cola local cifrada: resuelve la clave maestra de la bóveda del
/// SO (o la crea la primera vez) y abre el almacén SQLCipher en el directorio de
/// datos de la aplicación.
fn inicializar_outbox(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&dir)?;
    let ruta = dir.join("outbox.db");

    let boveda = BovedaKeyring::nueva(BOVEDA_SERVICIO, BOVEDA_CUENTA);
    let clave = obtener_o_crear(&boveda).map_err(|e| e.to_string())?;
    let almacen = OutboxSqlCipher::abrir(&ruta, &clave).map_err(|e| e.to_string())?;

    let estado = app.state::<EstadoOutbox>();
    let mut guard = estado
        .almacen
        .lock()
        .map_err(|_| "estado de la cola inconsistente")?;
    *guard = Some(Arc::new(almacen));
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let base_gateway =
        std::env::var("JUEZ_GATEWAY_URL").unwrap_or_else(|_| GATEWAY_POR_DEFECTO.to_string());

    // SEC-14: ventana de jitter; si la configuración es inválida, se cae al rango
    // por defecto en lugar de transmitir sin retraso.
    let jitter = VentanaJitter::nueva(
        env_u64("JUEZ_JITTER_MIN_MS", JITTER_MIN_POR_DEFECTO),
        env_u64("JUEZ_JITTER_MAX_MS", JITTER_MAX_POR_DEFECTO),
    )
    .unwrap_or_else(|_| {
        VentanaJitter::nueva(JITTER_MIN_POR_DEFECTO, JITTER_MAX_POR_DEFECTO).unwrap()
    });

    tauri::Builder::default()
        .manage(EstadoCliente::default())
        .manage(EstadoOutbox {
            almacen: Mutex::new(None),
            base_gateway,
            jitter,
            flush_ocupado: Arc::new(AtomicBool::new(false)),
        })
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            inicializar_outbox(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            verificar_entropia,
            iniciar_sesion,
            cerrar_sesion,
            estado_sesion,
            listar_mis_expedientes,
            obtener_expediente,
            firmar_fallo,
            emitir_fallo,
            previsualizar_saneamiento,
            sincronizar_outbox,
            pendientes_outbox,
            listar_outbox
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
