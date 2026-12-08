import { html, useRef } from '/ui/vendor/preact-htm.js';
import { isReset } from '/ui/lib/feed.js';
import { FeedRow } from './feed-row.js';

// Newest first. `rows` is the filtered, oldest-first list.
export function Feed({ rows, selected, fresh, showNamespace, onSelect }) {
  const box = useRef(null);
  const newest = [...rows].reverse();
  const onKeyDown = (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const sel = newest.filter((r) => !isReset(r));
    if (!sel.length) return;
    const at = sel.findIndex((r) => r.seq === selected);
    const next = e.key === 'ArrowDown' ? Math.min(at + 1, sel.length - 1) : Math.max(at - 1, 0);
    const seq = sel[at < 0 ? 0 : next].seq;
    onSelect(seq);
    const el = box.current && box.current.querySelector(`[data-seq="${seq}"]`);
    if (el) el.scrollIntoView({ block: 'nearest' });
  };
  return html`<div class="feed" role="listbox" aria-label="Requests" aria-activedescendant=${selected ? 'feed-row-' + selected : undefined} tabindex="0" ref=${box} onKeyDown=${onKeyDown}>
    ${newest.map((entry) => html`<${FeedRow} key=${entry.seq} entry=${entry} selected=${entry.seq === selected} fresh=${fresh.has(entry.seq)} showNamespace=${showNamespace} onSelect=${onSelect} />`)}
  </div>`;
}
