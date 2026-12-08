import { html, useState } from '/ui/vendor/preact-htm.js';
import { Card, useCard } from './card.js';

export function MfaCard({ ns }) {
  const flag = useCard(ns, '/admin0/mfa-required');
  const users = useCard(ns, '/admin0/mfa/users', { empty: [] });
  const [user, setUser] = useState('');
  const [required, setRequired] = useState(true);
  const [otp, setOtp] = useState(true);
  const [ask, setAsk] = useState(null);
  const [formError, setFormError] = useState('');
  const list = Array.isArray(users.data) ? users.data : [];

  const toggle = (e) => flag.send('/admin0/mfa-required', 'PUT', { required: e.target.checked });

  // PUT replaces a user's whole config, so an existing user keeps their authenticators; the
  // OTP box only adds or removes the otp ones.
  const save = async (e) => {
    e.preventDefault();
    const name = user.trim();
    if (!name) { setFormError('User is required'); return; }
    setFormError('');
    const existing = list.find((u) => u.user === name);
    const kept = (existing ? existing.authenticators || [] : []).filter((a) => a.type !== 'otp');
    const had = (existing ? existing.authenticators || [] : []).filter((a) => a.type === 'otp');
    const authenticators = [...kept, ...(otp ? (had.length ? had : [{ type: 'otp' }]) : [])];
    if (await users.send('/admin0/mfa/users/' + encodeURIComponent(name), 'PUT', { required, authenticators })) setUser('');
  };
  const edit = (u) => {
    setUser(u.user);
    setRequired(u.required !== false);
    setOtp((u.authenticators || []).some((a) => a.type === 'otp'));
    setFormError('');
  };
  const remove = (u) => setAsk({
    title: 'Delete MFA config?', body: 'This removes the MFA config for ' + u.user + '.', label: 'Delete',
    run: () => users.send('/admin0/mfa/users/' + encodeURIComponent(u.user), 'DELETE'),
  });

  return html`<${Card} title="MFA" error=${flag.error || users.error || formError} ask=${ask} onClose=${() => setAsk(null)}>
    <label class="set-check">
      <input type="checkbox" checked=${!!(flag.data && flag.data.required)} disabled=${!flag.data || flag.busy} onChange=${toggle} />
      Require MFA for every user
    </label>
    ${users.data && list.length === 0 ? html`<p class="muted">No per-user MFA configs.</p>` : null}
    <ul class="set-list">
      ${list.map((u) => html`<li class="set-item" key=${u.user}>
        <span class="grow">${u.user}</span>
        <span class="muted">${u.required === undefined ? 'global flag' : u.required ? 'required' : 'not required'}</span>
        <span class="chips">${(u.authenticators || []).map((a, i) => html`<span class="chip" key=${a.id || i}>${a.type}</span>`)}</span>
        <button type="button" class="btn2" aria-label=${'Edit MFA for ' + u.user} onClick=${() => edit(u)}>Edit</button>
        <button type="button" class="btn2 danger" aria-label=${'Delete MFA for ' + u.user} disabled=${users.busy} onClick=${() => remove(u)}>Delete</button>
      </li>`)}
    </ul>
    <form class="set-form" onSubmit=${save}>
      <label class="fld">User<input type="text" value=${user} onInput=${(e) => setUser(e.target.value)} placeholder="user@example.com" /></label>
      <label class="set-check"><input type="checkbox" checked=${required} onChange=${(e) => setRequired(e.target.checked)} />Require MFA for this user (overrides the global flag)</label>
      <label class="set-check"><input type="checkbox" checked=${otp} onChange=${(e) => setOtp(e.target.checked)} />Enrolled with an OTP authenticator</label>
      <div class="set-row"><button type="submit" class="btn" disabled=${users.busy}>Save user</button></div>
    </form>
  <//>`;
}
