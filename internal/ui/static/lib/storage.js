// safeStorage wraps localStorage so a blocked or throwing store never breaks the UI: reads give
// null, writes are dropped.
export const safeStorage = {
  getItem(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; }
  },
  setItem(key, value) {
    try { localStorage.setItem(key, value); } catch (e) { /* storage blocked */ }
  },
};
