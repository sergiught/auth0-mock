import { html, useState, useEffect } from '/ui/vendor/preact-htm.js';

let listeners = [];
let nextId = 1;

export function toast(message) {
  const item = { id: nextId++, message: String(message) };
  listeners.forEach((fn) => fn(item));
}

export function ToastHost() {
  const [items, setItems] = useState([]);
  useEffect(() => {
    const fn = (item) => {
      setItems((cur) => [...cur, item]);
      setTimeout(() => setItems((cur) => cur.filter((i) => i.id !== item.id)), 3500);
    };
    listeners.push(fn);
    return () => { listeners = listeners.filter((l) => l !== fn); };
  }, []);
  return html`<div class="toasts" role="status" aria-live="polite">
    ${items.map((i) => html`<div class="toast" key=${i.id}>${i.message}</div>`)}
  </div>`;
}
