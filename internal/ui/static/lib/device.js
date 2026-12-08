// Decides what the device-login poll loop does next.
export function devicePollStep(status, body, intervalS) {
  if (status === 200) return { done: true, tokens: body };
  const code = body?.error;
  if (code === 'authorization_pending') return { wait: intervalS };
  if (code === 'slow_down') return { wait: intervalS + 5 };
  return { done: true, error: code, description: body?.error_description };
}
