// Consola del JUEZ: bandeja de causas asignadas (SEC-06) y revisión del
// expediente (delito, partes, acusación, hechos, pruebas) antes de sentenciar.
//
// La emisión de la sentencia exige FIRMA DE UMBRAL en el dispositivo del juez
// (SEC-15): esa parte criptográfica se realiza en el cliente de alta seguridad
// (o en el módulo de firma en navegador, en desarrollo). Esta consola cubre la
// revisión; el botón de emisión indica el estado real sin simular una firma.

import { postAutenticado, ErrorAPI } from "../api";
import { aviso, el, limpiar, tarjeta } from "../ui";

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
      aviso(
        destino,
        "La firma de la sentencia se realiza con la clave de umbral en el dispositivo seguro del juez (SEC-15). Módulo de firma en navegador en preparación.",
        "ok",
      );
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
    );
  } catch (e) {
    limpiar(destino);
    const err = e as ErrorAPI;
    destino.append(el("p", { className: "vacio", textContent: err.estado === 403 ? "Acceso denegado a este expediente." : `Error (${err.message}).` }));
  }
}

function dato(etiqueta: string, valor: string): HTMLElement {
  return el("div", { className: "dato" }, [
    el("span", { className: "etiqueta", textContent: etiqueta }),
    el("span", { textContent: valor || "—" }),
  ]);
}
