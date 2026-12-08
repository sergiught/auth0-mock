import { html } from '/ui/vendor/preact-htm.js';

const MARK = { todo: '○', now: '●', done: '✓', error: '✕' };

// steps: [{ label, state: 'todo'|'now'|'done'|'error', note }]
export function StepTracker({ steps }) {
  return html`<ol class="steps">
    ${steps.map((s, i) => html`<li key=${i} class=${'step ' + s.state}>
      <span class="step-mark" aria-hidden="true">${MARK[s.state]}</span>
      <span class="step-label">${s.label}</span>
      ${s.note ? html`<span class="step-note" role=${s.state === 'error' ? 'alert' : null}>${s.note}</span>` : null}
    </li>`)}
  </ol>`;
}
