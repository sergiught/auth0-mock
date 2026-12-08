import { html, useEffect, useRef } from '/ui/vendor/preact-htm.js';

const FOCUSABLE = 'a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])';

// In-page modal. Focus is trapped inside; Esc closes. `actions` is a vnode (buttons).
export function Dialog({ title, onClose, actions, children }) {
  const box = useRef(null);
  useEffect(() => {
    const prev = document.activeElement;
    const first = box.current && box.current.querySelector(FOCUSABLE);
    (first || box.current).focus();
    return () => { if (prev && prev.focus) prev.focus(); };
  }, []);
  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key !== 'Tab') return;
    const items = [...box.current.querySelectorAll(FOCUSABLE)];
    if (!items.length) { e.preventDefault(); return; }
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === box.current)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };
  return html`<div class="dialog-backdrop" onMouseDown=${(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <div class="dialog glass" role="dialog" aria-modal="true" aria-label=${title} tabindex="-1" ref=${box} onKeyDown=${onKey}>
      <h2 class="dialog-title">${title}</h2>
      <div class="dialog-body">${children}</div>
      ${actions ? html`<div class="dialog-actions">${actions}</div>` : null}
    </div>
  </div>`;
}
