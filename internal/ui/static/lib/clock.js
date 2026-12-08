// Request shapes for the mock clock, plus a countdown helper.
export function clockStep(mode, seconds) {
  if (mode === 'real') {
    return { path: '/admin0/clock', method: 'PUT', body: { offset: `${seconds}s` } };
  }
  return { path: '/admin0/clock/advance', method: 'POST', body: { by: `${seconds}s` } };
}

export function secondsToExpire(exp, mockNowMs) {
  return Math.max(1, exp - Math.floor(mockNowMs / 1000) + 1);
}
