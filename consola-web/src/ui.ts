// Utilidades mínimas de DOM (sin framework, como el portal). Todo texto de
// origen no confiable se inserta con textContent, nunca con innerHTML: no hay
// superficie de XSS por interpolación.

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> = {},
  hijos: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const nodo = document.createElement(tag);
  Object.assign(nodo, props);
  for (const h of hijos) nodo.append(h);
  return nodo;
}

export function limpiar(nodo: HTMLElement): void {
  nodo.replaceChildren();
}

// aviso muestra un mensaje efímero (éxito o error) en el contenedor dado.
export function aviso(destino: HTMLElement, mensaje: string, tipo: "ok" | "error"): void {
  const caja = el("div", { className: `aviso aviso-${tipo}`, textContent: mensaje });
  destino.prepend(caja);
  setTimeout(() => caja.remove(), 6000);
}

// tarjeta agrupa contenido bajo un título.
export function tarjeta(titulo: string, cuerpo: Node[]): HTMLElement {
  return el("section", { className: "tarjeta" }, [el("h2", { textContent: titulo }), ...cuerpo]);
}

// campo arma una etiqueta + input y devuelve ambos para leerlos luego.
export function campo(
  etiqueta: string,
  attrs: Partial<HTMLInputElement> = {},
): { fila: HTMLElement; input: HTMLInputElement } {
  const input = el("input", { className: "input", ...attrs });
  const fila = el("label", { className: "campo" }, [el("span", { textContent: etiqueta }), input]);
  return { fila, input };
}

export function areaTexto(
  etiqueta: string,
  attrs: Partial<HTMLTextAreaElement> = {},
): { fila: HTMLElement; input: HTMLTextAreaElement } {
  const input = el("textarea", { className: "input area", ...attrs });
  const fila = el("label", { className: "campo" }, [el("span", { textContent: etiqueta }), input]);
  return { fila, input };
}

export function selector(
  etiqueta: string,
  opciones: { valor: string; texto: string }[],
): { fila: HTMLElement; input: HTMLSelectElement } {
  const input = el("select", { className: "input" });
  for (const o of opciones) input.append(el("option", { value: o.valor, textContent: o.texto }));
  const fila = el("label", { className: "campo" }, [el("span", { textContent: etiqueta }), input]);
  return { fila, input };
}
