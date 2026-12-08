// Landing page for the Playground's login popup: hands the result to the opener.
const q = new URLSearchParams(location.search);
if (window.opener) {
  window.opener.postMessage({
    type: 'auth0-mock-callback',
    code: q.get('code') || undefined,
    state: q.get('state') || undefined,
    error: q.get('error') || undefined,
    error_description: q.get('error_description') || undefined,
  }, location.origin);
  window.close();
} else {
  document.getElementById('msg').textContent = 'You can close this window.';
}
