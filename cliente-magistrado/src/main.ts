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
type VistaProgramacion = { programado: boolean; detalle: string };
type VistaSaneamiento = { texto: string; removidos: string[] };
type EntradaCola = { folio: string; expediente: string; estado: string; intentos: number };
type ExpedienteResumen = {
  id: string;
  numero: string;
  tipo: string;
  procesado: string;
  estado: string;
};
type ExpedienteDetalle = {
  id: string;
  numero: string;
  tipo: string;
  delito: string;
  fiscalia: string;
  procesado: string;
  defensor: string;
  victima: string;
  acusacion: string;
  hechos: string;
  pruebas: string[];
  estado: string;
};

type TipoPena = "privativa_libertad" | "multa" | "mixta";
type Pena = { tipo: TipoPena; duracion_meses?: number; multa_centavos?: number };
type SentenciaPenal = {
  numero_expediente: string;
  fecha: string;
  veredicto: "culpable" | "absuelto";
  considerandos: string;
  normas_aplicadas?: string[];
  pena?: Pena;
  motivo_absolucion?: string;
};

// Dominio institucional permitido (validación de UX en el cliente). La AUTORIDAD
// es el servidor: el gateway lo exige por variable de entorno DOMINIOS_PERMITIDOS.
const DOMINIO_PERMITIDO = "epn.edu.ec";

// --- Utilidades ------------------------------------------------------------

const $ = (id: string) => document.getElementById(id);

type Vista = "bandeja" | "detalle" | "asistente" | "cola";
type Paso = "redactar" | "revisar" | "firmar" | "comprobante";

let expedienteActual: ExpedienteResumen | null = null;

function mostrar(id: string, visible: boolean) {
  $(id)?.classList.toggle("oculto", !visible);
}

function mensaje(id: string, texto: string, tipo: "ok" | "error" | "" = "") {
  const el = $(id);
  if (!el) return;
  el.textContent = texto;
  el.className = "mensaje" + (tipo ? " " + tipo : "");
}

// --- Acceso ----------------------------------------------------------------

function correoValido(correo: string): boolean {
  return new RegExp(`^[^@\\s]+@${DOMINIO_PERMITIDO.replace(".", "\\.")}$`, "i").test(correo);
}

async function iniciarSesion(ev?: Event) {
  ev?.preventDefault();
  const correo = ($("entrada-correo") as HTMLInputElement)?.value.trim().toLowerCase() ?? "";
  const aviso = $("aviso-login");
  if (!correoValido(correo)) {
    if (aviso) {
      aviso.textContent = `Use su cuenta institucional (@${DOMINIO_PERMITIDO}).`;
      aviso.className = "nota error";
    }
    return;
  }
  try {
    await invoke<string>("iniciar_sesion", { sujeto: correo });
  } catch (e) {
    if (aviso) {
      aviso.textContent = `No se pudo ingresar: ${e}`;
      aviso.className = "nota error";
    }
    return;
  }
  await refrescarEstado();
}

async function cerrarSesion() {
  await invoke("cerrar_sesion");
  expedienteActual = null;
  await refrescarEstado();
}

async function refrescarEstado() {
  const estado = await invoke<VistaSesion>("estado_sesion");
  mostrar("vista-login", !estado.activa);
  mostrar("workspace", estado.activa);
  if (estado.activa) {
    const u = $("txt-usuario");
    if (u) u.textContent = estado.sujeto;
    irAVista("bandeja");
    await cargarBandeja();
    await refrescarPendientes();
  }
}

// --- Router de vistas ------------------------------------------------------

function irAVista(vista: Vista) {
  for (const v of ["bandeja", "detalle", "asistente", "cola"] as Vista[]) {
    mostrar(`vista-${v}`, v === vista);
  }
  marcarTab("tab-bandeja", vista === "bandeja" || vista === "detalle" || vista === "asistente");
  marcarTab("tab-cola", vista === "cola");
  $(`vista-${vista}`)?.focus();
}

function marcarTab(id: string, activa: boolean) {
  const tab = $(id);
  if (!tab) return;
  tab.classList.toggle("activa", activa);
  if (activa) tab.setAttribute("aria-current", "page");
  else tab.removeAttribute("aria-current");
}

// --- Bandeja ---------------------------------------------------------------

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
    for (const exp of expedientes) lista.appendChild(filaExpediente(exp));
  } catch (e) {
    const aviso = document.createElement("p");
    aviso.className = "mensaje error";
    aviso.textContent = `No se pudieron cargar los expedientes: ${e}`;
    lista.appendChild(aviso);
  }
}

function filaExpediente(exp: ExpedienteResumen): HTMLElement {
  const fila = document.createElement("div");
  fila.className = "fila-exp";

  const info = document.createElement("div");
  const num = document.createElement("div");
  num.className = "exp-num";
  num.textContent = `${exp.numero} · ${exp.tipo}`;
  const sub = document.createElement("div");
  sub.className = "exp-sub";
  sub.textContent = `Procesado: ${exp.procesado || "—"}`;
  info.append(num, sub);

  const acc = document.createElement("div");
  acc.className = "exp-acc";
  const badge = document.createElement("span");
  const resuelto = exp.estado === "resuelto";
  badge.className = "badge " + (resuelto ? "res" : "pend");
  badge.textContent = resuelto ? "Resuelto" : "Pendiente";
  acc.appendChild(badge);

  if (!resuelto) {
    const btn = document.createElement("button");
    btn.className = "primario";
    btn.type = "button";
    btn.textContent = "Abrir expediente";
    btn.setAttribute("aria-label", `Abrir el expediente ${exp.numero}`);
    btn.addEventListener("click", () => abrirDetalle(exp));
    acc.appendChild(btn);
  }

  fila.append(info, acc);
  return fila;
}

// --- Detalle del expediente (revisión de la causa, SEC-06) -----------------

async function abrirDetalle(exp: ExpedienteResumen) {
  expedienteActual = exp;
  irAVista("detalle");
  texto("det-numero", exp.numero);
  mensaje("msg-detalle", "");
  try {
    const d = await invoke<ExpedienteDetalle>("obtener_expediente", { id: exp.id });
    renderDetalle(d);
  } catch (e) {
    mensaje("msg-detalle", `No se pudo cargar el expediente: ${e}`, "error");
  }
}

// renderDetalle vuelca el detalle con textContent (anti-XSS) en cada campo.
function renderDetalle(d: ExpedienteDetalle) {
  texto("det-numero", d.numero);
  texto("det-delito", d.delito || "—");
  texto("det-tipo", d.tipo || "—");
  texto("det-estado", d.estado === "resuelto" ? "Resuelto" : "Pendiente");
  texto("det-fiscalia", d.fiscalia || "—");
  texto("det-procesado", d.procesado || "—");
  texto("det-defensor", d.defensor || "—");
  texto("det-victima", d.victima || "—");
  texto("det-acusacion", d.acusacion || "—");
  texto("det-hechos", d.hechos || "—");
  const ul = $("det-pruebas");
  if (ul) {
    ul.replaceChildren();
    if (d.pruebas && d.pruebas.length > 0) {
      for (const p of d.pruebas) {
        const li = document.createElement("li");
        li.textContent = p;
        ul.appendChild(li);
      }
    } else {
      const li = document.createElement("li");
      li.textContent = "Sin elementos registrados.";
      ul.appendChild(li);
    }
  }
}

// --- Asistente -------------------------------------------------------------

function abrirAsistente(exp: ExpedienteResumen) {
  expedienteActual = exp;
  texto("red-numero", exp.numero);
  texto("red-procesado", exp.procesado || "—");
  mensaje("msg-redactar", "");
  mensaje("msg-firmar", "");
  cargarBorrador(exp.id);
  sincronizarVeredicto();
  sincronizarTipoPena();
  irAPaso("redactar");
  irAVista("asistente");
}

function irAPaso(paso: Paso) {
  for (const p of ["redactar", "revisar", "firmar", "comprobante"] as Paso[]) {
    mostrar(`paso-${p}`, p === paso);
  }
  const indice: Record<Paso, number> = { redactar: 1, revisar: 2, firmar: 3, comprobante: 3 };
  const n = indice[paso];
  document.querySelectorAll<HTMLElement>(".paso-ind").forEach((el) => {
    const i = Number(el.dataset.ind);
    el.classList.toggle("on", i === n && paso !== "comprobante");
    el.classList.toggle("hecho", i < n || paso === "comprobante");
  });
}

function texto(id: string, valor: string) {
  const el = $(id);
  if (el) el.textContent = valor;
}

function veredictoSeleccionado(): "culpable" | "absuelto" {
  const sel = document.querySelector<HTMLInputElement>('input[name="veredicto"]:checked');
  return sel?.value === "absuelto" ? "absuelto" : "culpable";
}

function sincronizarVeredicto() {
  const culpable = veredictoSeleccionado() === "culpable";
  mostrar("bloque-pena", culpable);
  mostrar("bloque-absolucion", !culpable);
}

function sincronizarTipoPena() {
  const tipo = ($("entrada-tipo-pena") as HTMLSelectElement)?.value as TipoPena;
  mostrar("campo-duracion", tipo === "privativa_libertad" || tipo === "mixta");
  mostrar("campo-multa", tipo === "multa" || tipo === "mixta");
}

function construirSentencia(): SentenciaPenal {
  if (!expedienteActual) throw new Error("seleccione un expediente");
  const considerandos = ($("entrada-considerandos") as HTMLTextAreaElement)?.value.trim() ?? "";
  if (!considerandos) throw new Error("la sentencia debe incluir considerandos");

  const normas = (($("entrada-normas") as HTMLInputElement)?.value ?? "")
    .split(",").map((s) => s.trim()).filter((s) => s.length > 0);

  const s: SentenciaPenal = {
    numero_expediente: expedienteActual.numero,
    fecha: new Date().toISOString(),
    veredicto: veredictoSeleccionado(),
    considerandos,
    normas_aplicadas: normas.length > 0 ? normas : undefined,
  };
  if (s.veredicto === "culpable") {
    s.pena = construirPena();
  } else {
    const motivo = ($("entrada-motivo") as HTMLTextAreaElement)?.value.trim() ?? "";
    if (!motivo) throw new Error("una absolución debe indicar el motivo");
    s.motivo_absolucion = motivo;
  }
  return s;
}

function construirPena(): Pena {
  const tipo = ($("entrada-tipo-pena") as HTMLSelectElement)?.value as TipoPena;
  const meses = parseInt(($("entrada-duracion") as HTMLInputElement)?.value ?? "0", 10);
  const usd = parseFloat(($("entrada-multa") as HTMLInputElement)?.value ?? "0");
  const pena: Pena = { tipo };
  if (tipo === "privativa_libertad" || tipo === "mixta") {
    if (!Number.isFinite(meses) || meses <= 0) throw new Error("indique la duración en meses");
    pena.duracion_meses = meses;
  }
  if (tipo === "multa" || tipo === "mixta") {
    if (!Number.isFinite(usd) || usd <= 0) throw new Error("indique el monto de la multa");
    pena.multa_centavos = Math.round(usd * 100);
  }
  return pena;
}

// Render de la sentencia como documento. Usa textContent en todo el contenido
// del usuario (considerandos, motivo) para evitar inyección de HTML (anti-XSS).
function renderDocumento(s: SentenciaPenal) {
  const cont = $("doc-render");
  if (!cont) return;
  cont.replaceChildren();

  const enc = document.createElement("div");
  enc.className = "doc-encabezado";
  const trib = document.createElement("div");
  trib.className = "tribunal";
  trib.textContent = "Tribunal de Garantías Penales";
  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = `Sentencia · Expediente ${s.numero_expediente} · ${fechaLarga(s.fecha)}`;
  enc.append(trib, meta);

  const hVistos = document.createElement("h4");
  hVistos.textContent = "Vistos";
  const pVistos = document.createElement("p");
  pVistos.textContent = s.considerandos;

  const hResuelve = document.createElement("h4");
  hResuelve.textContent = "Resuelve";
  const pResuelve = document.createElement("p");
  pResuelve.append("Declarar al procesado ");
  const ver = document.createElement("span");
  if (s.veredicto === "culpable") {
    ver.className = "veredicto-culpable";
    ver.textContent = "culpable";
    pResuelve.append(ver, ` e imponer ${describirPena(s.pena!)}.`);
  } else {
    ver.className = "veredicto-absuelto";
    ver.textContent = "absuelto";
    pResuelve.append(ver, ". ");
    pResuelve.append(s.motivo_absolucion ?? "");
  }
  if (s.normas_aplicadas && s.normas_aplicadas.length > 0) {
    pResuelve.append(` Normas aplicadas: ${s.normas_aplicadas.join(", ")}.`);
  }

  const firma = document.createElement("div");
  firma.className = "doc-firma";
  firma.textContent = "Suscrita por el Tribunal — firma de grupo (no identifica al magistrado).";

  cont.append(enc, hVistos, pVistos, hResuelve, pResuelve, firma);
}

function describirPena(p: Pena): string {
  const partes: string[] = [];
  if (p.duracion_meses) partes.push(`pena privativa de libertad de ${p.duracion_meses} meses`);
  if (p.multa_centavos) partes.push(`multa de USD ${(p.multa_centavos / 100).toFixed(2)}`);
  return partes.join(" y ");
}

function resumenFallo(s: SentenciaPenal): string {
  if (s.veredicto === "absuelto") return "absolutoria";
  return `condenatoria · ${describirPena(s.pena!)}`;
}

function fechaLarga(iso: string): string {
  try {
    return new Date(iso).toLocaleString("es-EC", { dateStyle: "long", timeStyle: "short" });
  } catch {
    return iso;
  }
}

// Paso 1 → 2. Sanea el texto que se firmará (SEC-27) y lo refleja en el
// formulario, de modo que lo que el juez revisa sea idéntico a lo que firma.
async function aRevisar() {
  const ta = $("entrada-considerandos") as HTMLTextAreaElement | null;
  const crudo = ta?.value.trim() ?? "";
  if (crudo) {
    try {
      const san = await invoke<VistaSaneamiento>("previsualizar_saneamiento", { documento: crudo });
      if (ta) ta.value = san.texto;
      mensaje(
        "msg-revisar",
        san.removidos.length > 0 ? `Se ajustó el texto para quitar metadatos: ${san.removidos.join(", ")}.` : "",
        san.removidos.length > 0 ? "ok" : ""
      );
    } catch {
      mensaje("msg-revisar", "");
    }
  }
  let s: SentenciaPenal;
  try {
    s = construirSentencia();
  } catch (e) {
    mensaje("msg-redactar", (e as Error).message, "error");
    irAPaso("redactar");
    return;
  }
  renderDocumento(s);
  irAPaso("revisar");
}

// Paso 2 → 3
function aFirmar() {
  let s: SentenciaPenal;
  try {
    s = construirSentencia();
  } catch (e) {
    mensaje("msg-redactar", (e as Error).message, "error");
    irAPaso("redactar");
    return;
  }
  texto("firmar-titulo", `Está por firmar una sentencia ${s.veredicto === "culpable" ? "condenatoria" : "absolutoria"}`);
  texto(
    "firmar-detalle",
    `Expediente ${s.numero_expediente} · ${resumenFallo(s)}. Una vez firmada, queda registrada de forma permanente y no puede modificarse.`
  );
  irAPaso("firmar");
}

async function firmarYEmitir() {
  let s: SentenciaPenal;
  try {
    s = construirSentencia();
  } catch (e) {
    mensaje("msg-firmar", (e as Error).message, "error");
    return;
  }
  const documento = JSON.stringify(s);
  try {
    const r = await invoke<RespuestaEmision>("emitir_fallo", { documento });
    if (expedienteActual) localStorage.removeItem(claveBorrador(expedienteActual.id));
    texto("rec-expediente", s.numero_expediente);
    texto("rec-fecha", fechaLarga(new Date().toISOString()));
    texto("rec-folio", r.nonce);
    irAPaso("comprobante");
    sondearPendientes();
    await refrescarPendientes();
  } catch (e) {
    mensaje("msg-firmar", `No se pudo emitir: ${e}`, "error");
  }
}

// --- Borradores (locales) --------------------------------------------------

function claveBorrador(id: string): string {
  return `borrador:${id}`;
}

function guardarBorrador() {
  if (!expedienteActual) return;
  const datos = {
    considerandos: ($("entrada-considerandos") as HTMLTextAreaElement)?.value ?? "",
    veredicto: veredictoSeleccionado(),
    tipo: ($("entrada-tipo-pena") as HTMLSelectElement)?.value ?? "",
    duracion: ($("entrada-duracion") as HTMLInputElement)?.value ?? "",
    multa: ($("entrada-multa") as HTMLInputElement)?.value ?? "",
    motivo: ($("entrada-motivo") as HTMLTextAreaElement)?.value ?? "",
    normas: ($("entrada-normas") as HTMLInputElement)?.value ?? "",
  };
  localStorage.setItem(claveBorrador(expedienteActual.id), JSON.stringify(datos));
  const ind = $("estado-borrador");
  if (ind) {
    ind.textContent = "Borrador guardado";
    setTimeout(() => { if (ind.textContent === "Borrador guardado") ind.textContent = ""; }, 2500);
  }
}

function cargarBorrador(id: string) {
  const crudo = localStorage.getItem(claveBorrador(id));
  const set = (campo: string, v: string) => {
    const el = $(campo) as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null;
    if (el) el.value = v;
  };
  if (!crudo) {
    set("entrada-considerandos", "");
    set("entrada-motivo", "");
    set("entrada-normas", "");
    return;
  }
  try {
    const d = JSON.parse(crudo);
    set("entrada-considerandos", d.considerandos ?? "");
    set("entrada-tipo-pena", d.tipo ?? "privativa_libertad");
    set("entrada-duracion", d.duracion ?? "36");
    set("entrada-multa", d.multa ?? "500");
    set("entrada-motivo", d.motivo ?? "");
    set("entrada-normas", d.normas ?? "");
    const radio = document.querySelector<HTMLInputElement>(`input[name="veredicto"][value="${d.veredicto}"]`);
    if (radio) radio.checked = true;
  } catch {
    /* borrador corrupto: se ignora */
  }
}

// --- Cola de salida --------------------------------------------------------

async function refrescarPendientes() {
  let valor = "no disponible";
  try {
    valor = String(await invoke<number>("pendientes_outbox"));
  } catch {
    valor = "no disponible";
  }
  texto("txt-pendientes", valor);
  texto("nav-pendientes", valor === "no disponible" ? "0" : valor);
}

function sondearPendientes() {
  for (const ms of [2000, 5000, 11000, 20000]) setTimeout(refrescarPendientes, ms);
}

// Lista detallada de la cola: cada sentencia pendiente con su causa, folio y estado.
async function cargarCola() {
  await refrescarPendientes();
  const lista = $("lista-cola");
  if (!lista) return;
  lista.replaceChildren();
  mostrar("cola-vacia", false);
  let entradas: EntradaCola[] = [];
  try {
    entradas = await invoke<EntradaCola[]>("listar_outbox");
  } catch (e) {
    mensaje("msg-cola", `No se pudo leer la cola: ${e}`, "error");
    return;
  }
  if (entradas.length === 0) {
    mostrar("cola-vacia", true);
    return;
  }
  for (const e of entradas) lista.appendChild(filaCola(e));
}

function filaCola(e: EntradaCola): HTMLElement {
  const fila = document.createElement("div");
  fila.className = "fila-exp";
  const info = document.createElement("div");
  const num = document.createElement("div");
  num.className = "exp-num";
  num.textContent = e.expediente !== "—" ? `Causa ${e.expediente}` : "Sentencia";
  const sub = document.createElement("div");
  sub.className = "exp-sub";
  const folioCorto = e.folio.length > 8 ? `${e.folio.slice(0, 8)}…` : e.folio;
  sub.textContent = `Folio ${folioCorto} · ${e.intentos} intento(s)`;
  info.append(num, sub);
  const badge = document.createElement("span");
  badge.className = "badge " + (e.estado === "rechazado" ? "" : "pend");
  badge.textContent = e.estado === "rechazado" ? "Rechazada" : "En cola";
  fila.append(info, badge);
  return fila;
}

async function sincronizarOutbox() {
  try {
    const r = await invoke<VistaProgramacion>("sincronizar_outbox");
    mensaje("msg-cola", r.detalle, "ok");
    sondearPendientes();
  } catch (e) {
    mensaje("msg-cola", `No se pudo enviar: ${e}`, "error");
  }
  await cargarCola();
}

// --- Arranque --------------------------------------------------------------

window.addEventListener("DOMContentLoaded", () => {
  $("form-login")?.addEventListener("submit", iniciarSesion);
  $("btn-cerrar")?.addEventListener("click", cerrarSesion);

  $("tab-bandeja")?.addEventListener("click", () => { irAVista("bandeja"); cargarBandeja(); });
  $("tab-cola")?.addEventListener("click", () => { irAVista("cola"); cargarCola(); });
  $("btn-refrescar")?.addEventListener("click", cargarBandeja);

  $("btn-volver-bandeja")?.addEventListener("click", () => irAVista("bandeja"));
  $("btn-dictar")?.addEventListener("click", () => { if (expedienteActual) abrirAsistente(expedienteActual); });

  $("btn-cerrar-asistente")?.addEventListener("click", () => irAVista("detalle"));
  $("btn-a-revisar")?.addEventListener("click", aRevisar);
  $("btn-volver-redactar")?.addEventListener("click", () => irAPaso("redactar"));
  $("btn-a-firmar")?.addEventListener("click", aFirmar);
  $("btn-volver-revisar")?.addEventListener("click", () => irAPaso("revisar"));
  $("btn-firmar")?.addEventListener("click", firmarYEmitir);
  $("btn-guardar-borrador")?.addEventListener("click", guardarBorrador);
  $("btn-fin")?.addEventListener("click", () => { irAVista("bandeja"); cargarBandeja(); });

  $("btn-sincronizar")?.addEventListener("click", sincronizarOutbox);

  for (const radio of document.querySelectorAll('input[name="veredicto"]')) {
    radio.addEventListener("change", sincronizarVeredicto);
  }
  $("entrada-tipo-pena")?.addEventListener("change", sincronizarTipoPena);

  refrescarEstado();
});
