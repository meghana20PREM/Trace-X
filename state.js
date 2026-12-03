// Global reactive application state for TRACE-X

export const state = {
  user: null,
  sessionId: null,
  uiMode: 'beginner', // 'beginner' | 'advanced'
  currentNav: 'dashboard', // dashboard | investigations | ai | evidence | insights | history | reports | security | settings
  activeCaseId: null,
  cases: [],
  caseDetail: null,
  registrationEnabled: false,
  listeners: new Set(),
};

export function subscribe(fn) {
  state.listeners.add(fn);
  return () => state.listeners.delete(fn);
}

export function notify() {
  for (const fn of state.listeners) fn(state);
}

export function setState(patch) {
  Object.assign(state, patch);
  notify();
}
