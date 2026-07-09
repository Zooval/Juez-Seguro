// Mensajería del despacho: hilo por causa entre la secretaría y el juez
// ponente. Los remitentes son funciones ("Secretaría"/"Despacho"), nunca
// identidades: el servidor jamás envía nombres en el hilo. El hilo se
// actualiza cada pocos segundos por consulta (sin conexiones persistentes).

import { postAutenticado, ErrorAPI } from "../api";
import { areaTexto, aviso, el, limpiar, tarjeta } from "../ui";

interface Mensaje {
  remitente: string;
  texto: string;
  enviado_en: string;
}

const INTERVALO_MS = 5000;

// Un solo hilo visible a la vez: al montar uno nuevo se detiene el refresco
// del anterior (evita fugas de temporizadores al navegar entre causas).
let temporizador: number | undefined;

export function hiloMensajeria(expedienteID: string, rolPropio: "Despacho" | "Secretaría"): HTMLElement {
  if (temporizador !== undefined) {
    clearInterval(temporizador);
    temporizador = undefined;
  }

  const lista = el("div", { className: "hilo" }, [el("p", { className: "cargando", textContent: "Cargando mensajes…" })]);
  const texto = areaTexto("Nuevo mensaje", {
    rows: 2,
    placeholder: rolPropio === "Despacho" ? "Mensaje para secretaría…" : "Mensaje para el despacho de la causa…",
  });
  const enviar = el("button", { className: "btn-plano", type: "button", textContent: "Enviar" });

  const panel = tarjeta("Mensajería del despacho", [
    el("p", {
      className: "nota",
      textContent:
        "Comunicación interna de la causa. Los mensajes se identifican por función, no por persona, y se conservan cifrados.",
    }),
    lista,
    texto.fila,
    enviar,
  ]);

  const pintar = (mensajes: Mensaje[]): void => {
    limpiar(lista);
    if (mensajes.length === 0) {
      lista.append(el("p", { className: "vacio", textContent: "Sin mensajes en esta causa." }));
      return;
    }
    for (const m of mensajes) {
      const propio = m.remitente === rolPropio;
      lista.append(
        el("div", { className: `msg ${propio ? "msg-propio" : ""}` }, [
          el("small", { textContent: `${m.remitente} · ${new Date(m.enviado_en).toLocaleString()}` }),
          el("p", { textContent: m.texto }),
        ]),
      );
    }
    lista.scrollTop = lista.scrollHeight;
  };

  const cargar = async (): Promise<void> => {
    try {
      const mensajes = await postAutenticado<Mensaje[]>("/mensajes/hilo", { expediente_id: expedienteID });
      pintar(mensajes ?? []);
    } catch (e) {
      const err = e as ErrorAPI;
      if (temporizador !== undefined) {
        clearInterval(temporizador);
        temporizador = undefined;
      }
      limpiar(lista);
      lista.append(el("p", {
        className: "vacio",
        textContent: err.estado === 503 ? "La mensajería no está habilitada en este entorno." : `No se pudo cargar el hilo (${err.message}).`,
      }));
    }
  };

  enviar.addEventListener("click", async () => {
    const cuerpo = texto.input.value.trim();
    if (!cuerpo) return;
    enviar.disabled = true;
    try {
      await postAutenticado("/mensajes", { expediente_id: expedienteID, texto: cuerpo });
      texto.input.value = "";
      await cargar();
    } catch (e) {
      const err = e as ErrorAPI;
      aviso(panel, err.estado === 403 ? "No participas en la mensajería de esta causa." : `No se pudo enviar (${err.message}).`, "error");
    } finally {
      enviar.disabled = false;
    }
  });

  void cargar();
  temporizador = window.setInterval(() => void cargar(), INTERVALO_MS);
  return panel;
}
