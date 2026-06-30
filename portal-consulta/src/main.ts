import { verifyAsync } from "@noble/ed25519";

// URL del backend de consulta (persistencia). En producción se inyecta en build
// con VITE_API_URL; por defecto, la persistencia local.
const API = (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL ?? "http://127.0.0.1:8081";

type ResumenFallo = {
  id: string;
  posicion: number;
  expediente: string;
  veredicto: string;
  marca_temporal?: string;
};
type DetalleFallo = {
  id: string;
  documento: string; // base64 del documento (SentenciaPenal)
  prueba: string; // base64 de la firma de grupo
  hash_documento: string; // hex
  posicion: number;
  marca_temporal?: string;
};
type Pena = { tipo: string; duracion_meses?: number; multa_centavos?: number };
type SentenciaPenal = {
  numero_expediente: string;
  fecha: string;
  veredicto: "culpable" | "absuelto";
  considerandos: string;
  normas_aplicadas?: string[];
  pena?: Pena;
  motivo_absolucion?: string;
};

const $ = (id: string) => document.getElementById(id);
let cache: ResumenFallo[] = [];

function mostrar(id: string, visible: boolean) {
  $(id)?.classList.toggle("oculto", !visible);
}

function mensaje(id: string, texto: string, tipo: "ok" | "error" | "" = "") {
  const el = $(id);
  if (!el) return;
  el.textContent = texto;
  el.className = "mensaje" + (tipo ? " " + tipo : "");
}

// --- Codificaciones --------------------------------------------------------

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// --- Listado ---------------------------------------------------------------

async function cargarLista() {
  mensaje("msg-lista", "");
  const cont = $("resultados");
  if (!cont) return;
  cont.replaceChildren();
  mostrar("lista-vacia", false);
  try {
    const resp = await fetch(`${API}/fallos`);
    if (!resp.ok) throw new Error(`el servidor respondió ${resp.status}`);
    cache = (await resp.json()) as ResumenFallo[];
    pintarLista(cache);
  } catch (e) {
    mensaje("msg-lista", `No se pudo conectar con el servicio de consulta: ${e}`, "error");
  }
}

function pintarLista(lista: ResumenFallo[]) {
  const cont = $("resultados");
  if (!cont) return;
  cont.replaceChildren();
  mostrar("lista-vacia", lista.length === 0);
  for (const f of lista) cont.appendChild(filaFallo(f));
}

function filaFallo(f: ResumenFallo): HTMLElement {
  const fila = document.createElement("div");
  fila.className = "fila";
  const info = document.createElement("div");
  const num = document.createElement("div");
  num.className = "fila-num";
  num.textContent = `Causa ${f.expediente || "—"} · Penal`;
  const sub = document.createElement("div");
  sub.className = "fila-sub";
  sub.textContent = f.marca_temporal ? `Emitida el ${fechaCorta(f.marca_temporal)}` : "Emitida";
  info.append(num, sub);

  const acc = document.createElement("div");
  acc.className = "fila-acc";
  const badge = document.createElement("span");
  const cond = f.veredicto === "culpable";
  badge.className = "badge " + (cond ? "cond" : "abs");
  badge.textContent = cond ? "Condenatoria" : f.veredicto === "absuelto" ? "Absolutoria" : "—";
  const btn = document.createElement("button");
  btn.className = "secundario";
  btn.type = "button";
  btn.textContent = "Ver";
  btn.setAttribute("aria-label", `Ver la sentencia de la causa ${f.expediente}`);
  btn.addEventListener("click", () => abrirDetalle(f.id));
  acc.append(badge, btn);

  fila.append(info, acc);
  return fila;
}

function buscar() {
  const q = ($("entrada-busqueda") as HTMLInputElement)?.value.trim().toLowerCase() ?? "";
  if (!q) {
    pintarLista(cache);
    return;
  }
  pintarLista(cache.filter((f) => f.expediente.toLowerCase().includes(q) || f.id.toLowerCase().includes(q)));
}

// --- Detalle + verificación ------------------------------------------------

async function abrirDetalle(id: string) {
  mostrar("vista-lista", false);
  mostrar("vista-detalle", true);
  $("vista-detalle")?.focus();
  estadoVerif("verificando", "Verificando…", "");
  $("doc-render")?.replaceChildren();

  try {
    const [det, clave] = await Promise.all([
      fetch(`${API}/fallos/${id}`).then((r) => r.json() as Promise<DetalleFallo>),
      fetch(`${API}/clave-tribunal`).then((r) => r.json() as Promise<{ clave_publica: string }>),
    ]);

    const docBytes = b64ToBytes(det.documento);
    const sentencia = JSON.parse(new TextDecoder().decode(docBytes)) as SentenciaPenal;
    renderDocumento(sentencia);

    texto("meta-folio", det.id);
    texto("meta-fecha", det.marca_temporal ? fechaLarga(det.marca_temporal) : "—");
    texto("meta-posicion", String(det.posicion));
    texto("meta-hash", det.hash_documento.slice(0, 16) + "…");

    // Verificación criptográfica en el navegador (independiente del servidor).
    const valida = await verifyAsync(b64ToBytes(det.prueba), docBytes, hexToBytes(clave.clave_publica));
    if (valida) {
      estadoVerif("ok", "Firma de grupo válida", "Emitida por un magistrado del Tribunal, sin revelar quién.");
    } else {
      estadoVerif("mal", "Firma NO válida", "La sentencia no pudo verificarse contra la clave del tribunal.");
    }

    // Integridad de la cadena del ledger.
    try {
      const r = await fetch(`${API}/ledger/verificar`);
      texto("meta-cadena", r.ok ? "Cadena íntegra" : "Cadena comprometida");
      $("meta-cadena")?.classList.toggle("malo", !r.ok);
    } catch {
      texto("meta-cadena", "no disponible");
    }
  } catch (e) {
    estadoVerif("mal", "No se pudo verificar", `${e}`);
  }
}

function estadoVerif(clase: "verificando" | "ok" | "mal", titulo: string, sub: string) {
  const banner = $("banner-verif");
  if (banner) banner.className = "verificacion " + clase;
  texto("verif-titulo", titulo);
  texto("verif-sub", sub);
  const icono = $("verif-icono");
  if (icono) icono.textContent = clase === "ok" ? "✓" : clase === "mal" ? "✕" : "…";
}

// Render del documento con textContent (anti-XSS).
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
  meta.className = "doc-meta";
  meta.textContent = `Sentencia · Causa ${s.numero_expediente} · ${fechaLarga(s.fecha)}`;
  enc.append(trib, meta);

  const hVistos = document.createElement("h3");
  hVistos.textContent = "Vistos";
  const pVistos = document.createElement("p");
  pVistos.textContent = s.considerandos;

  const hResuelve = document.createElement("h3");
  hResuelve.textContent = "Resuelve";
  const pResuelve = document.createElement("p");
  pResuelve.append("Declarar al procesado ");
  const ver = document.createElement("span");
  if (s.veredicto === "culpable") {
    ver.className = "v-culpable";
    ver.textContent = "culpable";
    pResuelve.append(ver, s.pena ? ` e imponer ${describirPena(s.pena)}.` : ".");
  } else {
    ver.className = "v-absuelto";
    ver.textContent = "absuelto";
    pResuelve.append(ver, ". ", s.motivo_absolucion ?? "");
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

function texto(id: string, valor: string) {
  const el = $(id);
  if (el) el.textContent = valor;
}

function fechaCorta(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString("es-EC", { day: "2-digit", month: "short", year: "numeric" });
  } catch {
    return iso;
  }
}
function fechaLarga(iso: string): string {
  try {
    return new Date(iso).toLocaleString("es-EC", { dateStyle: "long", timeStyle: "short" });
  } catch {
    return iso;
  }
}

// --- Arranque --------------------------------------------------------------

window.addEventListener("DOMContentLoaded", () => {
  $("btn-buscar")?.addEventListener("click", buscar);
  $("entrada-busqueda")?.addEventListener("keydown", (e) => {
    if ((e as KeyboardEvent).key === "Enter") buscar();
  });
  $("btn-volver")?.addEventListener("click", () => {
    mostrar("vista-detalle", false);
    mostrar("vista-lista", true);
  });
  cargarLista();
});
