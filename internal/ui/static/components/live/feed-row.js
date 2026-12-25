import { html } from '/ui/vendor/preact-htm.js';
import { isReset } from '/ui/lib/feed.js';
import { statusClass, statusLabel, formatTime, formatDuration } from '/ui/lib/format.js';
import { rowTags } from '/ui/lib/live.js';

export function FeedRow({ entry, selected, fresh, showNamespace, onSelect }) {
  if (isReset(entry)) {
    return html`<div class="reset-divider" role="separator" data-seq=${entry.seq}><span>reset at ${formatTime(entry.time)}</span></div>`;
  }
  const tags = rowTags(entry);
  return html`<div class=${'req' + (selected ? ' sel' : '') + (fresh ? ' slide' : '')} role="option" id=${'feed-row-' + entry.seq} aria-selected=${selected} data-seq=${entry.seq} onClick=${() => onSelect(entry.seq)}>
    <span class="t">${formatTime(entry.time)}</span>
    <span class=${'chip-status ' + statusClass(entry.status, entry.error)}>${statusLabel(entry.status)}</span>
    <span class="m">${entry.method}</span>
    <span class="path" title=${entry.path}>${entry.path}</span>
    <span class="tag">${tags.kind}</span>
    ${showNamespace ? html`<span class="tag ns-tag">${entry.namespace || 'default'}</span>` : null}
    <span class="dur">${formatDuration(entry.durationMs || 0)}</span>
    ${tags.outcome ? html`<span class=${'tag ' + tags.outcome.tone}>${tags.outcome.text}</span>` : null}
  </div>`;
}
