import { invoke } from "@tauri-apps/api/core";

// --- Tipos espejo del backend ---------------------------------------------

type VistaSesion = { activa: boolean; sujeto: string };
type RespuestaEmision = {
  nonce: string;
  encolado: boolean;
  programado: boolean;
  detalle: string;
  metadatos_removidos: string[];
};
type VistaSaneamiento = { texto: string; removidos: string[] };
type VistaProgramacion = { programado: boolean; detalle: string };
type ExpedienteResumen = {
  id: string;
  numero: string;
  tipo: string;
  procesado: string;
  estado: string;
};

// SentenciaPenal: espejo de internal/contracts/sentencia_penal.go. Es el
// documento que se firma y viaja como documento_cifrado del SobreFallo.
type TipoPena = "privativa_libertad" | "multa" | "mixta";
type Pena = {
  tipo: TipoPena;
  duracion_meses?: number;
  multa_centavos?: number;
  detalle?: string;
};
type SentenciaPenal = {
  numero_expediente: string;
  fecha: string;
  veredicto: "culpable" | "absuelto";
  considerandos: string;
  normas_aplicadas?: string[];
  pena?: Pena;
  motivo_absolucion?: string;
};

// --- Utilidades de DOM -----------------------------------------------------

const $ = (id: string) => document.getElementById(id);

let expedienteActual: ExpedienteResumen | null = null;

function mostrar(id: string, visible: boolean) {
  $(id)?.classList.toggle("oculto", !visible);
}

function mostrarResultado(texto: string, error = false) {
  const el = $("resultado");
  if (el) {
    el.textContent = texto;
    el.classList.toggle("error", error);
  }
}

function mostrarOutbox(texto: string, error = false) {
  const el = $("resultado-outbox");
  if (el) {
    el.textContent = texto;
    el.classList.toggle("error", error);
  }
}

// --- Sesión y estado -------------------------------------------------------

async function refrescarEntropia() {
  const el = $("pildora-entropia");
  if (!el) return;
  try {
    await invoke("verificar_entropia");
    el.textContent = "entropía OK";
    el.classList.remove("mala");
  } catch {
    el.textContent = "entropía insuficiente";
    el.classList.add("mala");
  }
}

async function refrescarEstado() {
  const estado = await invoke<VistaSesion>("estado_sesion");
  mostrar("panel-login", !estado.activa);
  mostrar("panel-bandeja", estado.activa);
  mostrar("panel-outbox", estado.activa);
  mostrar("pildora-sesion", estado.activa);
  mostrar("btn-cerrar", estado.activa);
  if (estado.activa) {
    const s = $("pildora-sesion");
    if (s) s.textContent = `sesión: ${estado.sujeto}`;
    await cargarBandeja();
  } else {
    irABandeja(); // oculta el compositor
    mostrar("panel-bandeja", false);
    mostrar("panel-sentencia", false);
  }
  await refrescarPendientes();
}

async function iniciarSesion() {
  const sujeto = ($("entrada-sujeto") as HTMLInputElement)?.value.trim() ?? "";
  if (!sujeto) {
    mostrarResultado("Indique el identificador del magistrado.", true);
    return;
  }
  try {
    await invoke<string>("iniciar_sesion", { sujeto });
  } catch (e) {
    mostrarResultado(`No se pudo iniciar sesión: ${e}`, true);
    return;
  }
  await refrescarEstado();
}

async function cerrarSesion() {
  await invoke("cerrar_sesion");
  expedienteActual = null;
  mostrarResultado("Sesión cerrada. La clave privada se purgó de memoria.");
  await refrescarEstado();
}

// --- Bandeja de expedientes (SEC-06) --------------------------------------

async function cargarBandeja() {
  const lista = $("lista-expedientes");
  if (!lista) return;
  lista.replaceChildren();
  mostrar("bandeja-vacia", false);
  try {
    const expedientes = await invoke<ExpedienteResumen[]>("listar_mis_expedientes");
    if (expedientes.length === 0) {
      mostrar("bandeja-vacia", true);
      return;
    }
    for (const exp of expedientes) {
      lista.appendChild(filaExpediente(exp));
    }
  } catch (e) {
    const aviso = document.createElement("li");
    aviso.className = "error";
    aviso.textContent = `No se pudieron cargar los expedientes: ${e}`;
    lista.appendChild(aviso);
  }
}

// filaExpediente construye el elemento de lista con createElement/textContent
// (nunca innerHTML) para no inyectar contenido del caso como HTML (anti-XSS).
function filaExpediente(exp: ExpedienteResumen): HTMLLIElement {
  const li = document.createElement("li");
  li.className = "expediente";

  const info = document.createElement("div");
  info.className = "exp-info";
  const titulo = document.createElement("strong");
  titulo.textContent = `${exp.numero} · ${exp.tipo}`;
  const sub = document.createElement("span");
  sub.className = "exp-sub";
  sub.textContent = `Procesado: ${exp.procesado || "—"} · ${exp.estado}`;
  info.append(titulo, sub);

  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = "Dictar sentencia";
  btn.addEventListener("click", () => abrirCompositor(exp));

  li.append(info, btn);
  return li;
}

// --- Compositor de la sentencia penal -------------------------------------

function abrirCompositor(exp: ExpedienteResumen) {
  expedienteActual = exp;
  const num = $("sentencia-numero");
  if (num) num.textContent = exp.numero;
  const proc = $("sentencia-procesado");
  if (proc) proc.textContent = exp.procesado || "—";
  mostrarResultado("");
  mostrar("panel-bandeja", false);
  mostrar("panel-sentencia", true);
  sincronizarVeredicto();
}

function irABandeja() {
  mostrar("panel-sentencia", false);
  mostrar("panel-bandeja", true);
}

function veredictoSeleccionado(): "culpable" | "absuelto" {
  const sel = document.querySelector<HTMLInputElement>('input[name="veredicto"]:checked');
  return sel?.value === "absuelto" ? "absuelto" : "culpable";
}

// Muestra el bloque de pena o el de absolución según el veredicto.
function sincronizarVeredicto() {
  const culpable = veredictoSeleccionado() === "culpable";
  mostrar("bloque-pena", culpable);
  mostrar("bloque-absolucion", !culpable);
}

// Muestra los campos de duración y/o multa según el tipo de pena.
function sincronizarTipoPena() {
  const tipo = ($("entrada-tipo-pena") as HTMLSelectElement)?.value as TipoPena;
  mostrar("campo-duracion", tipo === "privativa_libertad" || tipo === "mixta");
  mostrar("campo-multa", tipo === "multa" || tipo === "mixta");
}

// Construye y valida la sentencia (validación espejo de SentenciaPenal.Validar
// en Go). Devuelve la sentencia o lanza un Error con el motivo.
function construirSentencia(): SentenciaPenal {
  if (!expedienteActual) throw new Error("seleccione un expediente de la bandeja");

  const considerandos = ($("entrada-considerandos") as HTMLTextAreaElement)?.value.trim() ?? "";
  if (!considerandos) throw new Error("la sentencia debe incluir considerandos");

  const normas = (($("entrada-normas") as HTMLInputElement)?.value ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  const sentencia: SentenciaPenal = {
    numero_expediente: expedienteActual.numero,
    fecha: new Date().toISOString(),
    veredicto: veredictoSeleccionado(),
    considerandos,
    normas_aplicadas: normas.length > 0 ? normas : undefined,
  };

  if (sentencia.veredicto === "culpable") {
    sentencia.pena = construirPena();
  } else {
    const motivo = ($("entrada-motivo") as HTMLTextAreaElement)?.value.trim() ?? "";
    if (!motivo) throw new Error("una absolución debe indicar el motivo");
    sentencia.motivo_absolucion = motivo;
  }
  return sentencia;
}

function construirPena(): Pena {
  const tipo = ($("entrada-tipo-pena") as HTMLSelectElement)?.value as TipoPena;
  const meses = parseInt(($("entrada-duracion") as HTMLInputElement)?.value ?? "0", 10);
  const usd = parseFloat(($("entrada-multa") as HTMLInputElement)?.value ?? "0");
  const pena: Pena = { tipo };

  if (tipo === "privativa_libertad" || tipo === "mixta") {
    if (!Number.isFinite(meses) || meses <= 0) {
      throw new Error("la pena privativa de libertad requiere una duración en meses");
    }
    pena.duracion_meses = meses;
  }
  if (tipo === "multa" || tipo === "mixta") {
    if (!Number.isFinite(usd) || usd <= 0) {
      throw new Error("la pena de multa requiere un monto");
    }
    pena.multa_centavos = Math.round(usd * 100);
  }
  return pena;
}

// SEC-27: vista previa del documento y de los metadatos que se eliminarán.
async function revisarSentencia() {
  let documento: string;
  try {
    documento = JSON.stringify(construirSentencia());
  } catch (e) {
    mostrarResultado(`No se puede revisar: ${(e as Error).message}`, true);
    return;
  }
  try {
    const r = await invoke<VistaSaneamiento>("previsualizar_saneamiento", { documento });
    const resumen =
      r.removidos.length > 0
        ? `Se eliminarán metadatos de: ${r.removidos.join(", ")}.`
        : "No se detectaron metadatos a eliminar.";
    mostrarResultado(`${resumen}\n\nDocumento a firmar:\n${r.texto}`);
  } catch (e) {
    mostrarResultado(`No se pudo revisar: ${e}`, true);
  }
}

// SEC-15/27/29: firma de grupo umbral + saneamiento + encolado cifrado.
async function emitirSentencia() {
  let documento: string;
  try {
    documento = JSON.stringify(construirSentencia());
  } catch (e) {
    mostrarResultado(`No se puede emitir: ${(e as Error).message}`, true);
    return;
  }
  try {
    const r = await invoke<RespuestaEmision>("emitir_fallo", { documento });
    const meta =
      r.metadatos_removidos.length > 0
        ? `\nMetadatos eliminados: ${r.metadatos_removidos.join(", ")}.`
        : "\nSin metadatos a eliminar.";
    mostrarResultado(
      `Sentencia firmada y emitida.\nNonce: ${r.nonce}\nEncolada cifrada; transmisión diferida (jitter).${meta}\n${r.detalle}`
    );
    sondearPendientes();
    await refrescarPendientes();
  } catch (e) {
    mostrarResultado(`Acción impedida: ${e}`, true);
    await refrescarEstado();
  }
}

// --- Cola local cifrada (SEC-29) ------------------------------------------

async function refrescarPendientes() {
  try {
    const n = await invoke<number>("pendientes_outbox");
    const el = $("txt-pendientes");
    if (el) el.textContent = String(n);
  } catch {
    const el = $("txt-pendientes");
    if (el) el.textContent = "no disponible";
  }
}

// SEC-14: la transmisión es diferida (jitter); se reconsulta el contador.
function sondearPendientes() {
  for (const ms of [2000, 5000, 11000, 20000]) {
    setTimeout(refrescarPendientes, ms);
  }
}

async function sincronizarOutbox() {
  try {
    const r = await invoke<VistaProgramacion>("sincronizar_outbox");
    mostrarOutbox(r.detalle);
    sondearPendientes();
  } catch (e) {
    mostrarOutbox(`No se pudo sincronizar: ${e}`, true);
  }
  await refrescarPendientes();
}

// --- Arranque --------------------------------------------------------------

window.addEventListener("DOMContentLoaded", () => {
  $("btn-iniciar")?.addEventListener("click", iniciarSesion);
  $("btn-cerrar")?.addEventListener("click", cerrarSesion);
  $("btn-refrescar-bandeja")?.addEventListener("click", cargarBandeja);
  $("btn-volver")?.addEventListener("click", irABandeja);
  $("btn-revisar")?.addEventListener("click", revisarSentencia);
  $("btn-emitir")?.addEventListener("click", emitirSentencia);
  $("btn-sincronizar")?.addEventListener("click", sincronizarOutbox);

  for (const radio of document.querySelectorAll('input[name="veredicto"]')) {
    radio.addEventListener("change", sincronizarVeredicto);
  }
  $("entrada-tipo-pena")?.addEventListener("change", sincronizarTipoPena);

  refrescarEntropia();
  refrescarEstado();
  sincronizarTipoPena();
});
