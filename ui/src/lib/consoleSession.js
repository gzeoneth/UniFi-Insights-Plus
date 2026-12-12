import { clearResultCache } from './sessionCache'
import { clearTransientPreferences } from './preferences'
import { clearRequestTimings } from './requestTimings'

export const LOGOUT_KEY = 'unifi-log-insight:logout'
export function notifySignOut() {
  try { localStorage.setItem(LOGOUT_KEY, String(Date.now())) } catch { /* Storage blocked */ }
}

export function clearConsoleSession() {
  clearResultCache()
  clearRequestTimings()
  clearTransientPreferences()
}
