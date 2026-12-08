import { html } from '/ui/vendor/preact-htm.js';

const STATUS = { todo: 'not started', now: 'current', skip: 'skipped', done: 'done', error: 'failed' };
const MARK = { todo: '○', now: '●', skip: '–', done: '✓', error: '✕' };

// steps: [{ label, state: 'todo'|'now'|'done'|'error'|'skip', note }]
export function StepTracker({ steps }) {
  return html`<ol class="steps">
    ${steps.map((s, i) => html`<li key=${i} class=${'step ' + s.state} aria-current=${s.state === 'now' ? 'step' : null}>
      <span class="step-mark" aria-hidden="true">${MARK[s.state]}</span>
      <span class="step-label">${s.label}</span>
      <span class="sr-only">(${STATUS[s.state]})</span>
      ${s.note ? html`<span class="step-note" role=${s.state === 'error' ? 'alert' : null}>${s.note}</span>` : null}
    </li>`)}
  </ol>`;
}
