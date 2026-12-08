import { html } from '/ui/vendor/preact-htm.js';

export function PlaygroundTab() {
  return html`<section class="page">
    <div class="glass card center">
      <h1 class="card-title">Playground arrives in the next release</h1>
      <p class="muted">Until then, browse every endpoint in the <a href="#/api">API reference</a> or watch requests arrive on <a href="#/live">Live</a>.</p>
    </div>
  </section>`;
}
