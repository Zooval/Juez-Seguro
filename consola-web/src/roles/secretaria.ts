// Consola de SECRETARÍA: ingreso de la causa penal (ficha estilo acta de
// ingreso/sorteo del sistema judicial) y asignación a un juez POR SORTEO
// criptográfico. Separación de funciones: el secretario no juzga ni elige juez;
// la identidad del ponente sorteado NUNCA se le muestra (jueces sin rostro,
// SEC-13/16) — el acta confirma la causa y su estado, no el nombre del juez.

import { postAutenticado, ErrorAPI } from "../api";
import { areaTexto, aviso, campo, el, limpiar, selector, tarjeta } from "../ui";
import { hiloMensajeria } from "./mensajeria";

interface RespExpediente {
  id: string;
  numero: string;
  estado: string;
}

interface RespCausa {
  id: string;
  numero: string;
  procesado: string;
  estado: string;
}

export function consolaSecretaria(app: HTMLElement): void {
  // --- Identificación de la causa (formato del número único de proceso:
  //     código de unidad-año-secuencial, como en e-SATJE). Se propone uno
  //     generado automáticamente; el campo queda editable por si la causa ya
  //     tiene número asignado en otro sistema. ---
  const numero = campo("Número único de causa (generado automáticamente)", { placeholder: "17282-2026-00123" });
  numero.input.value = generarNumeroCausa();
  const delito = campo("Delito / infracción (tipo penal)", { placeholder: "Robo — Art. 189 COIP" });

  // --- Partes procesales (modelo COIP) ---
  const procesado = campo("Procesado", { placeholder: "Iniciales o referencia reservada" });
  const victima = campo("Víctima / ofendido", { placeholder: "Iniciales o referencia reservada" });
  const fiscalia = campo("Fiscalía a cargo", { placeholder: "Fiscalía Especializada N° …" });
  const defensor = campo("Defensa técnica", { placeholder: "Defensoría Pública / abogado particular" });

  // --- Contenido de la causa que el juez revisará antes de sentenciar ---
  const acusacion = areaTexto("Acusación (dictamen fiscal)", {
    rows: 3,
    placeholder: "Cargos formulados por la Fiscalía contra el procesado.",
  });
  const hechos = areaTexto("Relación de los hechos", {
    rows: 4,
    placeholder: "Qué ocurrió, cuándo y dónde (base fáctica de la causa).",
  });
  const pruebas = areaTexto("Elementos de convicción (uno por línea)", {
    rows: 4,
    placeholder: "Pericia dactiloscópica\nTestimonio de la víctima\nParte policial de aprehensión",
  });

  const nivel = selector("Nivel de reserva de la causa", [
    { valor: "0", texto: "Público — causa ordinaria, sin reserva" },
    { valor: "1", texto: "Reservado — partes o materia sensibles" },
    { valor: "2", texto: "Secreto — crimen organizado / testigos protegidos" },
  ]);

  const boton = el("button", { className: "btn", textContent: "Ingresar causa y sortear juez" });
  const acta = el("div", { className: "detalle" });

  const seccion = tarjeta("Ingreso y sorteo de causa penal", [
    el("p", {
      className: "ayuda",
      textContent:
        "Al ingresar la causa, el sistema asigna al juez ponente mediante un sorteo imparcial entre los jueces habilitados para su nivel de reserva. La secretaría no elige al juez ni conoce su identidad.",
    }),
    numero.fila,
    delito.fila,
    el("div", { className: "fila-doble" }, [procesado.fila, victima.fila]),
    el("div", { className: "fila-doble" }, [fiscalia.fila, defensor.fila]),
    acusacion.fila,
    hechos.fila,
    pruebas.fila,
    nivel.fila,
    el("p", {
      className: "nota",
      textContent:
        "El nivel de reserva define qué jueces participan en el sorteo y quién puede consultar el expediente. Un juez habilitado para causas secretas conoce cualquier causa; uno habilitado solo para causas públicas, únicamente las públicas.",
    }),
    boton,
  ]);

  boton.addEventListener("click", async () => {
    if (!numero.input.value.trim() || !procesado.input.value.trim()) {
      aviso(seccion, "El número único de causa y el procesado son obligatorios.", "error");
      return;
    }
    boton.disabled = true;
    try {
      const ficha = {
        numero: numero.input.value.trim(),
        tipo: "penal",
        delito: delito.input.value.trim(),
        fiscalia: fiscalia.input.value.trim(),
        procesado: procesado.input.value.trim(),
        defensor: defensor.input.value.trim(),
        victima: victima.input.value.trim(),
        acusacion: acusacion.input.value.trim(),
        hechos: hechos.input.value.trim(),
        pruebas: pruebas.input.value.split("\n").map((p) => p.trim()).filter(Boolean),
        nivel: Number(nivel.input.value),
      };
      const r = await postAutenticado<RespExpediente>("/expedientes", ficha);
      aviso(seccion, `Causa ${r.numero} ingresada y asignada por sorteo.`, "ok");
      mostrarActa(acta, r, ficha, nivel.input.selectedOptions[0]?.textContent ?? "");
      for (const c of [delito, procesado, victima, fiscalia, defensor]) c.input.value = "";
      for (const a of [acusacion, hechos, pruebas]) a.input.value = "";
      numero.input.value = generarNumeroCausa(); // propone el número de la siguiente causa
    } catch (e) {
      const err = e as ErrorAPI;
      if (err.estado === 409) aviso(seccion, "No hay jueces habilitados para ese nivel, o la causa ya existe.", "error");
      else if (err.estado === 403) aviso(seccion, "No autorizado: tu rol no puede gestionar causas.", "error");
      else aviso(seccion, `No se pudo ingresar la causa (${err.message}).`, "error");
    } finally {
      boton.disabled = false;
    }
  });

  // --- Causas y mensajería: la lista de causas ingresadas, cada una con su
  //     hilo de despacho. Conecta el chat al negocio: la secretaría ya no
  //     memoriza identificadores, ve sus causas y abre el hilo de cualquiera. ---
  const listaCausas = el("div", { className: "lista" }, [el("p", { className: "cargando", textContent: "Cargando causas…" })]);
  const contenedorHilo = el("div", { className: "detalle" });
  const mensajeria = tarjeta("Causas y mensajería del despacho", [
    el("p", {
      className: "ayuda",
      textContent: "Estas son las causas ingresadas. Abre el hilo de cualquiera para comunicar novedades procesales a su despacho; el mensaje llega al juez ponente sin revelar su identidad.",
    }),
    listaCausas,
    contenedorHilo,
  ]);

  const refrescarCausas = async (): Promise<void> => {
    try {
      const causas = await postAutenticado<RespCausa[]>("/expedientes/recientes", {});
      limpiar(listaCausas);
      if (!causas || causas.length === 0) {
        listaCausas.append(el("p", { className: "vacio", textContent: "Aún no has ingresado causas." }));
        return;
      }
      for (const c of causas) {
        const abrir = el("button", { className: "btn-plano", type: "button", textContent: "Mensajes" });
        abrir.addEventListener("click", () => {
          limpiar(contenedorHilo);
          contenedorHilo.append(
            el("h3", { className: "titulo-hilo", textContent: `Despacho · Causa ${c.numero}` }),
            hiloMensajeria(c.id, "Secretaría"),
          );
          contenedorHilo.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
        listaCausas.append(
          el("div", { className: "fila" }, [
            el("div", {}, [
              el("strong", { textContent: `Causa ${c.numero}` }),
              el("small", { textContent: ` · ${c.procesado || "—"} · ${c.estado}` }),
            ]),
            abrir,
          ]),
        );
      }
    } catch (e) {
      limpiar(listaCausas);
      const err = e as ErrorAPI;
      listaCausas.append(el("p", { className: "vacio", textContent: err.estado === 403 ? "Tu rol no puede consultar causas." : `No se pudieron cargar (${err.message}).` }));
    }
  };

  void refrescarCausas();
  app.append(seccion, acta, mensajeria);

  // Al ingresar una causa nueva, refresca la lista para que aparezca de una.
  boton.addEventListener("click", () => setTimeout(() => void refrescarCausas(), 400));
}

// mostrarActa previsualiza el acta de ingreso y sorteo con lo efectivamente
// registrado. Deliberadamente NO muestra al juez asignado: solo confirma que el
// sorteo se realizó (protección del ponente).
function mostrarActa(
  destino: HTMLElement,
  r: RespExpediente,
  ficha: { delito: string; fiscalia: string; procesado: string; defensor: string; victima: string; acusacion: string; hechos: string; pruebas: string[] },
  etiquetaNivel: string,
): void {
  limpiar(destino);
  const listaPruebas = el("ul", { className: "pruebas" });
  for (const p of ficha.pruebas) listaPruebas.append(el("li", { textContent: p }));
  if (ficha.pruebas.length === 0) listaPruebas.append(el("li", { textContent: "—" }));

  destino.append(
    tarjeta(`Acta de ingreso y sorteo · Causa ${r.numero}`, [
      dato("Expediente", r.id),
      dato("Delito / infracción", ficha.delito),
      dato("Procesado", ficha.procesado),
      dato("Víctima / ofendido", ficha.victima),
      dato("Fiscalía", ficha.fiscalia),
      dato("Defensa", ficha.defensor),
      dato("Acusación", ficha.acusacion),
      dato("Hechos", ficha.hechos),
      el("div", { className: "dato" }, [el("span", { className: "etiqueta", textContent: "Elementos de convicción" }), listaPruebas]),
      dato("Nivel de reserva", etiquetaNivel),
      dato("Estado", r.estado),
      el("p", {
        className: "nota",
        textContent:
          "Juez ponente: asignado por sorteo. Por protección del juzgador, su identidad no se muestra a secretaría; la causa aparecerá en el despacho del juez designado.",
      }),
    ]),
  );
}

// generarNumeroCausa propone un número único de proceso con el formato del
// sistema judicial (código de unidad-año-secuencial). El secuencial se toma de
// una fuente aleatoria del navegador; si colisionara con una causa existente,
// el sistema rechaza el duplicado y basta con volver a intentar.
function generarNumeroCausa(): string {
  const unidad = "17282";
  const anio = new Date().getFullYear();
  const aleatorio = new Uint32Array(1);
  crypto.getRandomValues(aleatorio);
  const secuencial = String(aleatorio[0] % 100000).padStart(5, "0");
  return `${unidad}-${anio}-${secuencial}`;
}

function dato(etiqueta: string, valor: string): HTMLElement {
  return el("div", { className: "dato" }, [
    el("span", { className: "etiqueta", textContent: etiqueta }),
    el("span", { textContent: valor || "—" }),
  ]);
}
