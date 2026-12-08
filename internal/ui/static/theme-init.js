// Runs synchronously in <head> so the theme class is set before first paint.
(function () {
  var t;
  try { t = localStorage.getItem('auth0-mock-ui-theme'); } catch (e) { /* storage blocked */ }
  if (t !== 'dark' && t !== 'light') {
    t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
  }
  document.documentElement.classList.add(t + '-mode');
})();
