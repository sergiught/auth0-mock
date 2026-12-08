import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { buildRequest, sendRequest } from '/ui/lib/request.js';
import { ClientFields, AudienceField } from './fields.js';
import { ResultPanel } from './result-panel.js';
import { StepTracker } from './step-tracker.js';

const LABELS = ['Password login', 'Enrol an authenticator', 'Request a challenge', 'Verify the one-time code'];
const OTP_GRANT = 'http://auth0.com/oauth/grant-type/mfa-otp';

export function MfaSection({ ns, data, onToken }) {
  const [f, setF] = useState({ clientId: '', secret: '', audience: '', username: '', password: '', otp: '123456' });
  const [mfaToken, setMfaToken] = useState('');
  const [done, setDone] = useState(0); // steps completed
  const [err, setErr] = useState(null); // { step, note }
  const [assoc, setAssoc] = useState(null);
  const [enrolled, setEnrolled] = useState(false);
  const [notRequired, setNotRequired] = useState(false);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));

  // Sends one step's request; onOk runs when it succeeds.
  const call = async (step, spec, onOk) => {
    const req = buildRequest({ method: 'POST', ...spec }, ns, location.origin);
    setBusy(true);
    setErr(null);
    try {
      const res = await sendRequest(req);
      if (!alive.current) return;
      setResult(res);
      const b = res.body;
      const next = onOk(res);
      if (next === false) setErr({ step, note: b?.error_description || b?.error || 'Request failed (' + res.status + ')' });
      else setDone((d) => Math.max(d, step + 1));
    } catch (e) {
      if (!alive.current) return;
      setResult({ request: req, status: 0, ok: false, body: { error: 'network_error', error_description: e.message } });
      setErr({ step, note: e.message });
    }
    if (alive.current) setBusy(false);
  };

  const password = () => {
    setNotRequired(false);
    setMfaToken('');
    setAssoc(null);
    setEnrolled(false);
    setDone(0);
    setResult(null);
    const form = { grant_type: 'password', client_id: f.clientId, client_secret: f.secret, username: f.username, password: f.password, audience: f.audience, scope: 'openid' };
    call(0, { path: '/oauth/token', form }, (res) => {
      if (res.status === 403 && res.body?.error === 'mfa_required' && typeof res.body.mfa_token === 'string') {
        setMfaToken(res.body.mfa_token);
        return true;
      }
      if (res.ok) {
        setNotRequired(true);
        if (typeof res.body?.access_token === 'string') onToken(res.body.access_token);
        return true;
      }
      return false;
    });
  };
  const associate = () => call(1, { path: '/mfa/associate', json: { authenticator_types: ['otp'] }, bearer: mfaToken }, (res) => {
    if (res.status === 403 && res.body?.error_description === 'User is already enrolled.') {
      setEnrolled(true);
      return true;
    }
    if (!res.ok) return false;
    setEnrolled(false);
    setAssoc(res.body);
    setDone(3); // a new enrolment stays inactive until the code confirms it, so there is no challenge step
    return true;
  });
  const challenge = () => call(2, { path: '/mfa/challenge', json: { client_id: f.clientId, mfa_token: mfaToken, challenge_type: 'otp' } }, (res) => res.ok);
  const verify = () => call(3, { path: '/oauth/token', form: { grant_type: OTP_GRANT, mfa_token: mfaToken, otp: f.otp, client_id: f.clientId, client_secret: f.secret } }, (res) => {
    if (!res.ok) return false;
    if (typeof res.body?.access_token === 'string') onToken(res.body.access_token);
    return true;
  });

  const steps = LABELS.map((label, i) => {
    if (err && err.step === i) return { label, state: 'error', note: err.note };
    if (i === 2 && assoc && !enrolled) return { label, state: 'skip', note: 'Not needed: the code confirms a new enrolment' };
    if (i < done && !(notRequired && i > 0)) return { label, state: 'done', note: i === 1 && enrolled ? 'Already enrolled — continue with Challenge' : '' };
    return { label, state: i === done && !notRequired ? 'now' : 'todo' };
  });
  const has = !!mfaToken;

  return html`<div class="pg-split">
    <form class="pg-form" onSubmit=${(e) => { e.preventDefault(); password(); }}>
      <h2 class="pg-title">MFA walkthrough</h2>
      <p class="muted">Turn on MFA in Mock settings first, then step through the four calls.</p>
      <${ClientFields} idPrefix="mfa" clients=${data.clients} clientId=${f.clientId} secret=${f.secret} onChange=${set} />
      <label class="fld">Username<input type="text" value=${f.username} autocomplete="off" onInput=${(e) => set({ username: e.target.value })} /></label>
      <label class="fld">Password<input type="text" value=${f.password} autocomplete="off" onInput=${(e) => set({ password: e.target.value })} /></label>
      <${AudienceField} idPrefix="mfa" audiences=${data.audiences} value=${f.audience} onInput=${(v) => set({ audience: v })} />
      <button type="submit" class="btn" disabled=${busy}>1. Password login</button>
      <button type="button" class="btn" disabled=${busy || !has} onClick=${associate}>2. Enrol (associate)</button>
      <button type="button" class="btn" disabled=${busy || !has || (!!assoc && !enrolled)} onClick=${challenge}>3. Challenge</button>
      <label class="fld">One-time code<input type="text" value=${f.otp} autocomplete="off" onInput=${(e) => set({ otp: e.target.value })} /></label>
      <p class="muted">The mock accepts 123456.</p>
      <button type="button" class="btn" disabled=${busy || !has} onClick=${verify}>4. Verify code</button>
    </form>
    <div class="pg-out">
      <${StepTracker} steps=${steps} />
      ${notRequired ? html`<p class="muted">MFA isn't required for this user. <a href="#/playground/settings">Turn it on in Mock settings</a>.</p>` : null}
      ${assoc ? html`<div>
        <div class="muted">Secret</div><div class="sel">${assoc.secret || ''}</div>
        <div class="muted">Barcode URI</div><div class="sel">${assoc.barcode_uri || ''}</div>
      </div>` : null}
      <${ResultPanel} result=${result} ctx=${data.ctx} />
    </div>
  </div>`;
}
