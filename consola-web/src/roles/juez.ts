// Consola del JUEZ: bandeja de causas asignadas (SEC-06), revisión del expediente
// (delito, partes, acusación, hechos, pruebas) y EMISIÓN DE LA SENTENCIA firmada
// en el propio navegador (W3, SEC-13/15/16/27).
//
// La firma se realiza con la clave del tribunal cargada en memoria de la pestaña
// (ver ./firma.ts) sobre el documento saneado (./saneamiento.ts). Es una firma
// ed25519 estándar de una sola clave, no de umbral: límite honesto documentado en
// firma.ts. El botón ya NO es un placeholder; produce un SobreFallo real y lo
// encola por POST /fallos.

import { postAutenticado, sesionActual, ErrorAPI } from "../api";
import { areaTexto, aviso, campo, el, limpiar, selector, tarjeta } from "../ui";
import { hiloMensajeria } from "./mensajeria";
import { auditar, sanear, type ContextoEmision } from "./saneamiento";
import {
  cargarClaveDesdeHex,
  claveActual,
  firmarSentencia,
  generarClaveDemo,
  type Pena,
  type SentenciaPenal,
  type TipoPena,
  type Veredicto,
} from "./firma";

interface ResumenExpediente {
  id: string;
  numero: string;
  tipo: string;
  procesado: string;
  estado: string;
}

interface DetalleExpediente {
  id: string;
  numero: string;
  delito: string;
  fiscalia: string;
  procesado: string;
  defensor: string;
  victima: string;
  acusacion: string;
  hechos: string;
  pruebas: string[];
  estado: string;
}

export async function consolaJuez(app: HTMLElement): Promise<void> {
  const lista = el("div", { className: "lista" }, [el("p", { className: "cargando", textContent: "Cargando causas…" })]);
  const detalle = el("div", { className: "detalle" });
  const seccion = tarjeta("Mis causas asignadas", [lista]);
  app.append(seccion, detalle);

  try {
    const causas = await postAutenticado<ResumenExpediente[]>("/mis-expedientes", {});
    limpiar(lista);
    if (!causas || causas.length === 0) {
      lista.append(el("p", { className: "vacio", textContent: "No tienes causas asignadas." }));
      return;
    }
    for (const c of causas) {
      const abrir = el("button", { className: "btn-plano", textContent: "Revisar" });
      abrir.addEventListener("click", () => verDetalle(detalle, c.id));
      lista.append(
        el("div", { className: "fila" }, [
          el("div", {}, [
            el("strong", { textContent: `Causa ${c.numero}` }),
            el("small", { textContent: ` · ${c.procesado} · ${c.estado}` }),
          ]),
          abrir,
        ]),
      );
    }
  } catch (e) {
    limpiar(lista);
    const err = e as ErrorAPI;
    aviso(seccion, err.estado === 403 ? "Tu rol no puede consultar causas." : `Error al cargar (${err.message}).`, "error");
  }
}

async function verDetalle(destino: HTMLElement, id: string): Promise<void> {
  limpiar(destino);
  destino.append(el("p", { className: "cargando", textContent: "Cargando expediente…" }));
  try {
    const d = await postAutenticado<DetalleExpediente>("/expediente", { id });
    limpiar(destino);
    const pruebas = el("ul", { className: "pruebas" });
    for (const p of d.pruebas ?? []) pruebas.append(el("li", { textContent: p }));

    const emitir = el("button", { className: "btn", textContent: "Dictar y firmar sentencia" });
    emitir.addEventListener("click", () => {
      emitir.disabled = true;
      destino.append(panelEmision(d));
    });

    destino.append(
      tarjeta(`Expediente ${d.numero}`, [
        dato("Delito", d.delito),
        dato("Fiscalía", d.fiscalia),
        dato("Procesado", d.procesado),
        dato("Defensa", d.defensor),
        dato("Ofendido", d.victima),
        dato("Acusación", d.acusacion),
        dato("Hechos", d.hechos),
        el("div", { className: "dato" }, [el("span", { className: "etiqueta", textContent: "Pruebas" }), pruebas]),
        dato("Estado", d.estado),
        emitir,
      ]),
      hiloMensajeria(d.id, "Despacho"),
    );
  } catch (e) {
    limpiar(destino);
    const err = e as ErrorAPI;
    destino.append(el("p", { className: "vacio", textContent: err.estado === 403 ? "Acceso denegado a este expediente." : `Error (${err.message}).` }));
  }
}

// panelEmision arma el compositor de la sentencia + la carga de la clave del
// tribunal y el botón de firma. Todo el texto se inserta con textContent (sin XSS).
function panelEmision(d: DetalleExpediente): HTMLElement {
  // --- Clave de firma (solo en memoria de esta ventana) ---
  const semilla = campo("Clave privada de firma", {
    type: "password",
    autocomplete: "off",
    placeholder: "Pégala desde tu gestor de contraseñas",
  });
  const estadoClave = el("p", { className: "vacio" });
  const cargar = el("button", { className: "btn-plano", type: "button", textContent: "Cargar clave" });
  const generar = el("button", { className: "btn-plano", type: "button", textContent: "Generar clave nueva" });

  const pintarClave = (): void => {
    const c = claveActual();
    estadoClave.textContent = c
      ? `Clave de firma lista · identificador ${c.publicaHex.slice(0, 12)}…`
      : "Aún no has cargado tu clave de firma.";
  };
  pintarClave();

  cargar.addEventListener("click", async () => {
    try {
      await cargarClaveDesdeHex(semilla.input.value);
      semilla.input.value = "";
      pintarClave();
      aviso(panel, "Clave de firma cargada correctamente.", "ok");
    } catch (e) {
      aviso(panel, `No se pudo cargar la clave: ${(e as Error).message}.`, "error");
    }
  });
  generar.addEventListener("click", async () => {
    const { seedHex } = await generarClaveDemo();
    pintarClave();
    const c = claveActual();
    // La clave nueva se muestra de forma PERSISTENTE (no en un aviso efímero):
    // el operador debe poder copiarla con calma. Solo se usa al preparar el
    // sistema por primera vez.
    estadoClave.textContent =
      `Clave nueva generada. Guarda la clave privada en tu gestor de contraseñas: ${seedHex} · ` +
      `Entrega el identificador público al administrador del sistema para su registro: ${c?.publicaHex}`;
  });

  const bloqueClave = tarjeta("Clave de firma", [
    el("p", {
      className: "nota",
      textContent:
        "Por seguridad, la clave permanece únicamente en esta ventana y se descarta al cerrarla o recargarla; por eso se solicita en cada sesión. «Generar clave nueva» solo se usa al preparar el sistema por primera vez.",
    }),
    semilla.fila,
    el("div", { className: "acciones" }, [cargar, generar]),
    estadoClave,
  ]);

  // --- Compositor de la sentencia ---
  const veredicto = selector("Veredicto", [
    { valor: "culpable", texto: "Culpable (condena)" },
    { valor: "absuelto", texto: "Absuelto" },
  ]);
  const considerandos = areaTexto("Considerandos", {
    rows: 5,
    placeholder: "Fundamentación de la resolución. Los datos personales o técnicos se depuran automáticamente antes de la firma.",
  });
  const normas = campo("Normas aplicadas (separadas por coma)", { placeholder: "Art. 000 COIP, …" });

  const tipoPena = selector("Tipo de pena", [
    { valor: "privativa_libertad", texto: "Privativa de libertad" },
    { valor: "multa", texto: "Multa" },
    { valor: "mixta", texto: "Mixta" },
  ]);
  const duracion = campo("Duración (meses)", { type: "number", min: "0" });
  const multa = campo("Multa (USD)", { type: "number", min: "0", step: "0.01" });
  const detalle = campo("Detalle de la pena", {});
  const bloquePena = el("div", { className: "grupo" }, [tipoPena.fila, duracion.fila, multa.fila, detalle.fila]);

  const motivo = areaTexto("Motivo de la absolución", { rows: 3 });
  const bloqueMotivo = el("div", { className: "grupo", hidden: true }, [motivo.fila]);

  const alternarVeredicto = (): void => {
    const culpable = veredicto.input.value === "culpable";
    bloquePena.hidden = !culpable;
    bloqueMotivo.hidden = culpable;
  };
  veredicto.input.addEventListener("change", alternarVeredicto);
  alternarVeredicto();

  const firmar = el("button", { className: "btn", type: "button", textContent: "Firmar y emitir sentencia" });
  firmar.addEventListener("click", () => emitirSentencia(d, panel, firmar, {
    veredicto,
    considerandos,
    normas,
    tipoPena,
    duracion,
    multa,
    detalle,
    motivo,
  }));

  const panel = tarjeta(`Emitir sentencia · Causa ${d.numero}`, [
    bloqueClave,
    veredicto.fila,
    considerandos.fila,
    normas.fila,
    bloquePena,
    bloqueMotivo,
    firmar,
  ]);
  return panel;
}

interface Campos {
  veredicto: { input: HTMLSelectElement };
  considerandos: { input: HTMLTextAreaElement };
  normas: { input: HTMLInputElement };
  tipoPena: { input: HTMLSelectElement };
  duracion: { input: HTMLInputElement };
  multa: { input: HTMLInputElement };
  detalle: { input: HTMLInputElement };
  motivo: { input: HTMLTextAreaElement };
}

async function emitirSentencia(d: DetalleExpediente, panel: HTMLElement, boton: HTMLButtonElement, c: Campos): Promise<void> {
  const clave = claveActual();
  if (!clave) {
    aviso(panel, "Carga primero la clave del tribunal.", "error");
    return;
  }

  // Contexto de saneamiento: el identificador del juez (sujeto de la sesión) NO
  // debe quedar en el documento (rompería el anonimato SEC-13/16).
  const contexto: ContextoEmision = { autor: sesionActual()?.sujeto };

  const considerandos = sanear(c.considerandos.input.value, contexto);
  const veredicto = c.veredicto.input.value as Veredicto;

  const sentencia: SentenciaPenal = {
    numero_expediente: d.numero,
    fecha: new Date().toISOString(),
    veredicto,
    considerandos: considerandos.texto,
  };
  const normas = c.normas.input.value.split(",").map((n) => n.trim()).filter(Boolean);
  if (normas.length > 0) sentencia.normas_aplicadas = normas;

  const textosSaneados: string[] = [considerandos.texto];

  if (veredicto === "culpable") {
    const pena = construirPena(c);
    if (typeof pena === "string") {
      aviso(panel, pena, "error");
      return;
    }
    if (pena.detalle) {
      const s = sanear(pena.detalle, contexto);
      pena.detalle = s.texto;
      textosSaneados.push(s.texto);
    }
    sentencia.pena = pena;
  } else {
    const s = sanear(c.motivo.input.value, contexto);
    if (s.texto.trim() === "") {
      aviso(panel, "Una absolución debe indicar el motivo.", "error");
      return;
    }
    sentencia.motivo_absolucion = s.texto;
    textosSaneados.push(s.texto);
  }

  if (considerandos.texto.trim() === "") {
    aviso(panel, "La sentencia debe incluir considerandos.", "error");
    return;
  }

  // FALLAR CERRADO (SEC-27): si tras sanear aún hay metadatos residuales, no se firma.
  const residuo = auditar(textosSaneados.join("\n"));
  if (residuo.length > 0) {
    aviso(panel, `No se puede firmar: el texto aún contiene datos identificatorios (${residuo.join(", ")}). Revísalo antes de continuar.`, "error");
    return;
  }

  boton.disabled = true;
  boton.textContent = "Firmando…";
  try {
    const sobre = await firmarSentencia(sentencia, clave);
    // expediente_id viaja junto al sobre para que la causa quede RESUELTA en el
    // sistema al emitir (cierre del ciclo expediente↔sentencia).
    await postAutenticado("/fallos", { fallo: sobre, expediente_id: d.id });
    aviso(panel, `Sentencia firmada y remitida para su registro (referencia ${sobre.nonce}). La causa queda resuelta.`, "ok");
    boton.textContent = "Sentencia emitida";
  } catch (e) {
    const err = e as ErrorAPI;
    let mensaje = `No se pudo emitir: ${err.message}.`;
    if (err.estado === 403) mensaje = "No estás autorizado para emitir sentencias en esta causa.";
    if (err.estado === 409) mensaje = "Esta causa ya tiene una sentencia emitida.";
    aviso(panel, mensaje, "error");
    boton.disabled = false;
    boton.textContent = "Firmar y emitir sentencia";
  }
}

// construirPena valida los campos de la pena y la arma, o devuelve un mensaje de
// error (misma coherencia que SentenciaPenal.Validar en el backend).
function construirPena(c: Campos): Pena | string {
  const tipo = c.tipoPena.input.value as TipoPena;
  const meses = Number(c.duracion.input.value);
  const usd = Number(c.multa.input.value);
  const centavos = Math.round(usd * 100);
  const pena: Pena = { tipo };
  const detalle = c.detalle.input.value.trim();
  if (detalle) pena.detalle = detalle;

  const exigeMeses = tipo === "privativa_libertad" || tipo === "mixta";
  const exigeMonto = tipo === "multa" || tipo === "mixta";
  if (exigeMeses) {
    if (!Number.isInteger(meses) || meses <= 0) return "La pena privativa de libertad requiere duración en meses.";
    pena.duracion_meses = meses;
  }
  if (exigeMonto) {
    if (!Number.isFinite(centavos) || centavos <= 0) return "La pena de multa requiere un monto.";
    pena.multa_centavos = centavos;
  }
  return pena;
}

function dato(etiqueta: string, valor: string): HTMLElement {
  return el("div", { className: "dato" }, [
    el("span", { className: "etiqueta", textContent: etiqueta }),
    el("span", { textContent: valor || "—" }),
  ]);
}
