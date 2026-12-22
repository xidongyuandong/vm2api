// Multi-tenant policy for self-service device unbanning.
// One config file, hot-reloaded by mtime. v1 (single owner) files keep working as a one-tenant pilot.
import { createHmac } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'

const FILE = '/run/vm-recovery/config.json'
const HEX64 = /^[a-f0-9]{64}$/
const OWNER = /^[A-Za-z0-9_-]{8,64}$/
const MODES = new Set(['off', 'pilot', 'all'])
const RECHECK_MS = 5000
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k)

export const deriveSecret = (master, owner) =>
  createHmac('sha256', master).update('recovery-tenant:' + owner).digest('hex')

function limitOf(v, fallback) {
  return Number.isInteger(v) && v >= 0 && v <= 1000 ? v : fallback
}

// Returns a normalized policy or null when the file is unusable. Never throws.
export function parsePolicy(raw) {
  try {
    if (!raw || typeof raw !== 'object' || raw.enabled !== true) return null
    const tenants = new Map()
    let base, mode, master = null, defaults
    if (raw.version === 2 || own(raw, 'tenants')) {
      if (!MODES.has(raw.mode) || !HEX64.test(raw.masterSecret || '')) return null
      mode = raw.mode
      master = raw.masterSecret
      const { tenants: list = [], masterSecret, mode: _m, defaults: d = {}, ...rest } = raw
      base = rest
      defaults = { monthlyQuota: limitOf(d.monthlyQuota, 4), writes: d.writes !== false }
      for (const t of list) {
        if (!t || !OWNER.test(t.owner || '')) return null
        if (tenants.has(t.owner)) return null
        if (t.secret !== undefined && !HEX64.test(t.secret)) return null
        tenants.set(t.owner, { ...t })
      }
    } else {
      // v1: one owner, legacy secret.
      if (!OWNER.test(raw.owner || '') || !raw.username || !HEX64.test(raw.secret || '')) return null
      mode = 'pilot'
      const { owner, username, secret, analysisExternal, ...rest } = raw
      base = rest
      defaults = { monthlyQuota: 4, writes: true }
      tenants.set(owner, { owner, username, secret, analysisExternal })
    }
    return { mode, master, base, defaults, tenants, cache: new Map() }
  } catch {
    return null
  }
}

let state = { mtimeMs: -1, checked: -Infinity, policy: null }
export function currentPolicy(now = Date.now(), file = FILE) {
  if (state.file !== file) state = { mtimeMs: -1, checked: -Infinity, policy: null, file }
  if (now - state.checked < RECHECK_MS) return state.policy
  state.checked = now
  try {
    const m = statSync(file).mtimeMs
    if (m !== state.mtimeMs) {
      state.policy = parsePolicy(JSON.parse(readFileSync(file, 'utf8')))
      state.mtimeMs = m
    }
  } catch {
    state.policy = null
    state.mtimeMs = -1
  }
  return state.policy
}
export const resetPolicyCache = () => { state = { mtimeMs: -1, checked: -Infinity, policy: null } }

// Tenant-scoped config used by every recovery module as `cfg`.
// `username` is required when it must be verified (panel login); capture paths pass owner only.
export function tenantConfig(owner, username, policy = currentPolicy()) {
  if (!policy || policy.mode === 'off' || typeof owner !== 'string' || !owner) return null
  const t = policy.tenants.get(owner)
  if (t && t.enabled === false) return null
  if (policy.mode === 'pilot' && !t) return null
  if (username !== undefined && t?.username && t.username !== username) return null
  const key = owner + '\0' + (username ?? '')
  const hit = policy.cache.get(key)
  if (hit) return hit
  const secret = t?.secret ?? (policy.master ? deriveSecret(policy.master, owner) : null)
  if (!secret) return null
  const writes = policy.base.writes === true && (t?.writes ?? policy.defaults.writes) !== false
  const ext = t?.analysisExternal ?? policy.base.analysisExternal
  const { analysisExternal, writes: _w, ...base } = policy.base
  const cfg = Object.freeze({
    ...base,
    ...(t?.diagnoseKeys ? { diagnoseKeys: t.diagnoseKeys } : {}),
    ...(t?.unlockKeys ? { unlockKeys: t.unlockKeys } : {}),
    owner,
    username: username ?? t?.username,
    secret,
    writes,
    monthlyQuota: limitOf(t?.monthlyQuota, policy.defaults.monthlyQuota),
    // An external model may serve any key of the tenant unless the tenant pins one.
    analysisExternal: ext ? { ...ext, owner, keyId: t?.analysisExternal?.keyId ?? ext.keyId ?? null } : undefined,
  })
  policy.cache.set(key, cfg)
  return cfg
}

export const listTenants = (policy = currentPolicy()) =>
  policy ? [...policy.tenants.values()].map(t => ({ owner: t.owner, username: t.username, enabled: t.enabled !== false, monthlyQuota: t.monthlyQuota ?? null })) : []
