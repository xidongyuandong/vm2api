/**
 * Inbound Claude CLI & Claude Desktop latest-release version gate.
 *
 * - Polls official Claude CLI & Claude Desktop release feeds in the background
 *   (zero network I/O on the request hot path).
 * - Fail-open when upstream release feeds are temporarily unreachable (retains
 *   last known snapshot or falls back to configured static min_version).
 * - Supports shadow/enforce modes, release grace window, anti-spoofing UA vs
 *   billing `cc_version` cross-check, and configurable patch-lag tolerance for
 *   headless Claude Desktop / embedded IDE & SDK clients.
 */
import { ErrorCode, ErrorType, makeError } from '../core/errors.mjs'

export const CLAUDE_CLI_GCS_LATEST_URL =
  'https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/latest'
export const CLAUDE_CLI_NPM_LATEST_URL = 'https://registry.npmjs.org/@anthropic-ai/claude-code/latest'
export const CLAUDE_DESKTOP_DARWIN_RELEASES_URL =
  'https://downloads.claude.ai/releases/darwin/universal/RELEASES.json'
export const CLAUDE_DESKTOP_WIN_RELEASES_URL = 'https://downloads.claude.ai/releases/win32/x64/RELEASES'

const DEFAULT_FETCH_TIMEOUT_MS = 8000
const MIN_REFRESH_MINUTES = 1
const MAX_REFRESH_MINUTES = 1440
const MAX_GRACE_MINUTES = 1440
const MAX_PATCH_LAG = 500

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)$/i
const CLAUDE_CLI_UA_FULL_RE =
  /^claude-cli\/(\d+\.\d+\.\d+)\s*\(\s*external\s*,\s*([a-z0-9_-]+)(?:[^)]*)\)/i
const CLAUDE_CLI_UA_BARE_RE = /^claude-cli\/(\d+\.\d+\.\d+)(?:\s|$)/i
const DESKTOP_ELECTRON_UA_RE = /^Mozilla\/5\.0 .*\bClaude\/(\d+\.\d+\.\d+)\b.*\bElectron\/\d+\.\d+\.\d+\b/
const BILLING_VERSION_RE = /x-anthropic-billing-header:[^\n]*\bcc_version=(\d+\.\d+\.\d+)/i
const BILLING_ENTRYPOINT_RE = /x-anthropic-billing-header:[^\n]*\bcc_entrypoint=([a-z0-9_-]+)/i
const WIN_NUPKG_RE = /AnthropicClaude-(\d+\.\d+\.\d+)-full\.nupkg/gi

const STANDALONE_CLI_ENTRYPOINTS = new Set(['cli', 'sdk-cli', 'cli-bg'])
const DESKTOP_ENTRYPOINTS = new Set(['claude-desktop', 'claude-desktop-3p', 'desktop', 'cowork', 'local-agent'])

export const DEFAULT_CLIENT_VERSION_GATE = Object.freeze({
  enabled: false,
  mode: 'shadow',
  grace_minutes: 60,
  refresh_minutes: 10,
  claude_cli: Object.freeze({
    enabled: true,
    policy: 'latest',
    min_version: '',
    max_embedded_patch_lag: 5,
  }),
  claude_desktop: Object.freeze({
    enabled: true,
    policy: 'latest',
    min_version: '',
    embedded_cli_policy: 'lag',
    max_cli_patch_lag: 5,
    min_embedded_cli: '',
    gate_connection_probe: false,
  }),
  reject_unknown_version: false,
})

export function parseSemver(raw) {
  const m = String(raw ?? '')
    .trim()
    .match(SEMVER_RE)
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3])]
}

export function normalizeSemver(raw) {
  const parts = parseSemver(raw)
  return parts ? `${parts[0]}.${parts[1]}.${parts[2]}` : ''
}

export function compareSemver(a, b) {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (!pa || !pb) return 0
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1
  }
  return 0
}

export function subtractPatchLag(version, lag = 0) {
  const parts = parseSemver(version)
  if (!parts) return ''
  const n = Math.max(0, Math.min(MAX_PATCH_LAG, Math.trunc(Number(lag) || 0)))
  return `${parts[0]}.${parts[1]}.${Math.max(0, parts[2] - n)}`
}

function clampInt(raw, fallback, min, max) {
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.max(min, Math.min(max, Math.trunc(n)))
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v)
}

export function normalizeClientVersionGateConfig(raw) {
  const src = isPlainObject(raw) ? raw : {}
  const cliSrc = isPlainObject(src.claude_cli) ? src.claude_cli : {}
  const desktopSrc = isPlainObject(src.claude_desktop) ? src.claude_desktop : {}

  const mode = String(src.mode || DEFAULT_CLIENT_VERSION_GATE.mode).trim().toLowerCase()
  const cliPolicy = String(cliSrc.policy || DEFAULT_CLIENT_VERSION_GATE.claude_cli.policy)
    .trim()
    .toLowerCase()
  const desktopPolicy = String(desktopSrc.policy || DEFAULT_CLIENT_VERSION_GATE.claude_desktop.policy)
    .trim()
    .toLowerCase()
  const embeddedCliPolicy = String(
    desktopSrc.embedded_cli_policy || DEFAULT_CLIENT_VERSION_GATE.claude_desktop.embedded_cli_policy,
  )
    .trim()
    .toLowerCase()

  return {
    enabled: src.enabled === true,
    mode: mode === 'enforce' ? 'enforce' : 'shadow',
    grace_minutes: clampInt(
      src.grace_minutes,
      DEFAULT_CLIENT_VERSION_GATE.grace_minutes,
      0,
      MAX_GRACE_MINUTES,
    ),
    refresh_minutes: clampInt(
      src.refresh_minutes,
      DEFAULT_CLIENT_VERSION_GATE.refresh_minutes,
      MIN_REFRESH_MINUTES,
      MAX_REFRESH_MINUTES,
    ),
    claude_cli: {
      enabled: cliSrc.enabled !== false,
      policy: cliPolicy === 'min_version' ? 'min_version' : 'latest',
      min_version: normalizeSemver(cliSrc.min_version),
      max_embedded_patch_lag: clampInt(
        cliSrc.max_embedded_patch_lag,
        DEFAULT_CLIENT_VERSION_GATE.claude_cli.max_embedded_patch_lag,
        0,
        MAX_PATCH_LAG,
      ),
    },
    claude_desktop: {
      enabled: desktopSrc.enabled !== false,
      policy: desktopPolicy === 'min_version' ? 'min_version' : 'latest',
      min_version: normalizeSemver(desktopSrc.min_version),
      embedded_cli_policy: ['lag', 'latest', 'min_version', 'off'].includes(embeddedCliPolicy)
        ? embeddedCliPolicy
        : 'lag',
      max_cli_patch_lag: clampInt(
        desktopSrc.max_cli_patch_lag,
        DEFAULT_CLIENT_VERSION_GATE.claude_desktop.max_cli_patch_lag,
        0,
        MAX_PATCH_LAG,
      ),
      min_embedded_cli: normalizeSemver(desktopSrc.min_embedded_cli),
      gate_connection_probe: desktopSrc.gate_connection_probe === true,
    },
    reject_unknown_version: src.reject_unknown_version === true,
  }
}

export function clientVersionGateFromRouting(routing) {
  return normalizeClientVersionGateConfig(routing?.compatibility?.client_version_gate)
}

export function mergeClientVersionGatePatch(prevRaw, patchRaw) {
  const prev = isPlainObject(prevRaw) ? prevRaw : {}
  const patch = isPlainObject(patchRaw) ? patchRaw : {}
  const merged = {
    ...prev,
    ...patch,
    claude_cli: {
      ...(isPlainObject(prev.claude_cli) ? prev.claude_cli : {}),
      ...(isPlainObject(patch.claude_cli) ? patch.claude_cli : {}),
    },
    claude_desktop: {
      ...(isPlainObject(prev.claude_desktop) ? prev.claude_desktop : {}),
      ...(isPlainObject(patch.claude_desktop) ? patch.claude_desktop : {}),
    },
  }
  return normalizeClientVersionGateConfig(merged)
}

export function validateClientVersionGateConfig(raw) {
  const problems = []
  if (raw == null) return problems
  if (!isPlainObject(raw)) {
    problems.push('client_version_gate 必须是对象')
    return problems
  }
  if (raw.enabled != null && typeof raw.enabled !== 'boolean') {
    problems.push('client_version_gate.enabled 必须是布尔')
  }
  if (raw.mode != null && !['shadow', 'enforce'].includes(String(raw.mode).trim().toLowerCase())) {
    problems.push(`client_version_gate.mode 必须是 shadow / enforce，收到 ${raw.mode}`)
  }
  if (raw.grace_minutes != null) {
    const n = Number(raw.grace_minutes)
    if (!Number.isInteger(n) || n < 0 || n > MAX_GRACE_MINUTES) {
      problems.push(`client_version_gate.grace_minutes 必须是 0–${MAX_GRACE_MINUTES} 的整数`)
    }
  }
  if (raw.refresh_minutes != null) {
    const n = Number(raw.refresh_minutes)
    if (!Number.isInteger(n) || n < MIN_REFRESH_MINUTES || n > MAX_REFRESH_MINUTES) {
      problems.push(
        `client_version_gate.refresh_minutes 必须是 ${MIN_REFRESH_MINUTES}–${MAX_REFRESH_MINUTES} 的整数`,
      )
    }
  }
  if (raw.reject_unknown_version != null && typeof raw.reject_unknown_version !== 'boolean') {
    problems.push('client_version_gate.reject_unknown_version 必须是布尔')
  }
  if (raw.claude_cli != null) {
    const cli = raw.claude_cli
    if (!isPlainObject(cli)) {
      problems.push('client_version_gate.claude_cli 必须是对象')
    } else {
      if (cli.enabled != null && typeof cli.enabled !== 'boolean') {
        problems.push('client_version_gate.claude_cli.enabled 必须是布尔')
      }
      if (cli.policy != null && !['latest', 'min_version'].includes(String(cli.policy).trim().toLowerCase())) {
        problems.push(`client_version_gate.claude_cli.policy 必须是 latest / min_version，收到 ${cli.policy}`)
      }
      if (cli.min_version != null && String(cli.min_version).trim() !== '' && !parseSemver(cli.min_version)) {
        problems.push('client_version_gate.claude_cli.min_version 必须是语义版本号（如 2.1.357）')
      }
      if (cli.max_embedded_patch_lag != null) {
        const n = Number(cli.max_embedded_patch_lag)
        if (!Number.isInteger(n) || n < 0 || n > MAX_PATCH_LAG) {
          problems.push(`client_version_gate.claude_cli.max_embedded_patch_lag 必须是 0–${MAX_PATCH_LAG} 的整数`)
        }
      }
    }
  }
  if (raw.claude_desktop != null) {
    const desk = raw.claude_desktop
    if (!isPlainObject(desk)) {
      problems.push('client_version_gate.claude_desktop 必须是对象')
    } else {
      if (desk.enabled != null && typeof desk.enabled !== 'boolean') {
        problems.push('client_version_gate.claude_desktop.enabled 必须是布尔')
      }
      if (desk.policy != null && !['latest', 'min_version'].includes(String(desk.policy).trim().toLowerCase())) {
        problems.push(`client_version_gate.claude_desktop.policy 必须是 latest / min_version，收到 ${desk.policy}`)
      }
      if (desk.min_version != null && String(desk.min_version).trim() !== '' && !parseSemver(desk.min_version)) {
        problems.push('client_version_gate.claude_desktop.min_version 必须是语义版本号（如 19.56994.1）')
      }
      if (
        desk.embedded_cli_policy != null &&
        !['lag', 'latest', 'min_version', 'off'].includes(String(desk.embedded_cli_policy).trim().toLowerCase())
      ) {
        problems.push(
          `client_version_gate.claude_desktop.embedded_cli_policy 必须是 lag / latest / min_version / off，收到 ${desk.embedded_cli_policy}`,
        )
      }
      if (desk.max_cli_patch_lag != null) {
        const n = Number(desk.max_cli_patch_lag)
        if (!Number.isInteger(n) || n < 0 || n > MAX_PATCH_LAG) {
          problems.push(`client_version_gate.claude_desktop.max_cli_patch_lag 必须是 0–${MAX_PATCH_LAG} 的整数`)
        }
      }
      if (
        desk.min_embedded_cli != null &&
        String(desk.min_embedded_cli).trim() !== '' &&
        !parseSemver(desk.min_embedded_cli)
      ) {
        problems.push('client_version_gate.claude_desktop.min_embedded_cli 必须是语义版本号（如 2.1.355）')
      }
      if (desk.gate_connection_probe != null && typeof desk.gate_connection_probe !== 'boolean') {
        problems.push('client_version_gate.claude_desktop.gate_connection_probe 必须是布尔')
      }
    }
  }
  return problems
}

function headerText(headers, key) {
  if (!headers || typeof headers !== 'object') return ''
  const target = key.toLowerCase()
  if (Object.prototype.hasOwnProperty.call(headers, target)) {
    const val = headers[target]
    return String(Array.isArray(val) ? val[0] : (val ?? '')).trim()
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return String(Array.isArray(v) ? v[0] : (v ?? '')).trim()
    }
  }
  return ''
}

function extractBillingMetadata(body) {
  const sys = body?.system
  const texts = []
  if (typeof sys === 'string') {
    texts.push(sys)
  } else if (Array.isArray(sys)) {
    for (const block of sys) {
      if (typeof block === 'string') texts.push(block)
      else if (block && typeof block.text === 'string') texts.push(block.text)
    }
  }
  for (const text of texts) {
    const vm = BILLING_VERSION_RE.exec(text)
    if (vm) {
      const em = BILLING_ENTRYPOINT_RE.exec(text)
      return {
        version: normalizeSemver(vm[1]),
        entrypoint: em ? em[1].toLowerCase() : '',
      }
    }
  }
  return { version: '', entrypoint: '' }
}

/**
 * Classify the inbound client and extract version signals from headers + body.
 */
export function extractClientVersionInfo(headers = {}, body = {}) {
  const ua = headerText(headers, 'user-agent')
  const clientPlatform = headerText(headers, 'anthropic-client-platform').toLowerCase()
  const desktopHeaderVersion = normalizeSemver(headerText(headers, 'anthropic-client-version'))
  const billing = extractBillingMetadata(body)

  // 1. Claude Desktop Electron probe / title request
  const electronMatch = DESKTOP_ELECTRON_UA_RE.exec(ua)
  if (electronMatch) {
    return {
      kind: 'claude_desktop',
      subkind: 'desktop_electron',
      entrypoint: 'desktop-electron',
      cliVersion: '',
      billingVersion: billing.version,
      desktopVersion: normalizeSemver(electronMatch[1]),
      rawUserAgent: ua,
    }
  }

  // 2. Claude CLI UA family (`claude-cli/X.Y.Z ...`)
  const fullMatch = CLAUDE_CLI_UA_FULL_RE.exec(ua)
  const bareMatch = fullMatch ? null : CLAUDE_CLI_UA_BARE_RE.exec(ua)
  if (fullMatch || bareMatch) {
    const uaCliVersion = normalizeSemver((fullMatch || bareMatch)[1])
    const entrypoint = (fullMatch?.[2] || billing.entrypoint || 'cli').toLowerCase()
    // Cross-check UA version against billing header cc_version: take the lower
    // version so casually rewriting User-Agent cannot bypass the gate.
    const effectiveCliVersion =
      billing.version && compareSemver(billing.version, uaCliVersion) < 0 ? billing.version : uaCliVersion

    if (clientPlatform === 'desktop_app' && desktopHeaderVersion) {
      return {
        kind: 'claude_desktop',
        subkind: 'desktop_app_headers',
        entrypoint,
        cliVersion: effectiveCliVersion,
        billingVersion: billing.version,
        desktopVersion: desktopHeaderVersion,
        rawUserAgent: ua,
      }
    }
    if (DESKTOP_ENTRYPOINTS.has(entrypoint) || clientPlatform === 'desktop_app') {
      return {
        kind: 'claude_desktop',
        subkind: 'desktop_embedded_cli',
        entrypoint,
        cliVersion: effectiveCliVersion,
        billingVersion: billing.version,
        desktopVersion: desktopHeaderVersion,
        rawUserAgent: ua,
      }
    }
    if (STANDALONE_CLI_ENTRYPOINTS.has(entrypoint)) {
      return {
        kind: 'claude_cli',
        subkind: 'standalone_cli',
        entrypoint,
        cliVersion: effectiveCliVersion,
        billingVersion: billing.version,
        desktopVersion: '',
        rawUserAgent: ua,
      }
    }
    return {
      kind: 'claude_cli_embedded',
      subkind: 'embedded_cli',
      entrypoint,
      cliVersion: effectiveCliVersion,
      billingVersion: billing.version,
      desktopVersion: '',
      rawUserAgent: ua,
    }
  }

  // 3. Explicit Desktop app headers without claude-cli UA
  if (clientPlatform === 'desktop_app' && desktopHeaderVersion) {
    return {
      kind: 'claude_desktop',
      subkind: 'desktop_app_headers',
      entrypoint: 'desktop_app',
      cliVersion: billing.version,
      billingVersion: billing.version,
      desktopVersion: desktopHeaderVersion,
      rawUserAgent: ua,
    }
  }

  // 4. Proxied official Claude Code with rewritten UA but intact billing header
  if (billing.version) {
    const ep = billing.entrypoint || 'proxied'
    if (DESKTOP_ENTRYPOINTS.has(ep)) {
      return {
        kind: 'claude_desktop',
        subkind: 'desktop_embedded_cli',
        entrypoint: ep,
        cliVersion: billing.version,
        billingVersion: billing.version,
        desktopVersion: '',
        rawUserAgent: ua,
      }
    }
    if (STANDALONE_CLI_ENTRYPOINTS.has(ep)) {
      return {
        kind: 'claude_cli',
        subkind: 'billing_cli',
        entrypoint: ep,
        cliVersion: billing.version,
        billingVersion: billing.version,
        desktopVersion: '',
        rawUserAgent: ua,
      }
    }
    return {
      kind: 'claude_cli_embedded',
      subkind: 'billing_embedded_cli',
      entrypoint: ep,
      cliVersion: billing.version,
      billingVersion: billing.version,
      desktopVersion: '',
      rawUserAgent: ua,
    }
  }

  return {
    kind: 'unknown',
    subkind: 'unknown',
    entrypoint: '',
    cliVersion: '',
    billingVersion: '',
    desktopVersion: '',
    rawUserAgent: ua,
  }
}

export async function fetchLatestClaudeCliRelease({
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  gcsUrl = CLAUDE_CLI_GCS_LATEST_URL,
  npmUrl = CLAUDE_CLI_NPM_LATEST_URL,
} = {}) {
  const errors = []
  if (typeof fetchImpl !== 'function') {
    return { version: '', source: null, pubDateMs: null, error: 'fetch unavailable' }
  }
  try {
    const res = await fetchImpl(gcsUrl, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const version = normalizeSemver(await res.text())
    if (!version) throw new Error('invalid semver response')
    return { version, source: 'gcs', pubDateMs: null, error: null }
  } catch (err) {
    errors.push(`gcs: ${err?.message || String(err)}`)
  }
  try {
    const res = await fetchImpl(npmUrl, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const version = normalizeSemver(data?.version)
    if (!version) throw new Error('missing semver in npm response')
    return { version, source: 'npm', pubDateMs: null, error: null }
  } catch (err) {
    errors.push(`npm: ${err?.message || String(err)}`)
  }
  return { version: '', source: null, pubDateMs: null, error: errors.join('; ') }
}

export async function fetchLatestClaudeDesktopRelease({
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  darwinUrl = CLAUDE_DESKTOP_DARWIN_RELEASES_URL,
  winUrl = CLAUDE_DESKTOP_WIN_RELEASES_URL,
} = {}) {
  const errors = []
  if (typeof fetchImpl !== 'function') {
    return { version: '', source: null, pubDateMs: null, error: 'fetch unavailable' }
  }
  try {
    const res = await fetchImpl(darwinUrl, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    const version = normalizeSemver(data?.currentRelease)
    if (!version) throw new Error('missing currentRelease')
    let pubDateMs = null
    if (Array.isArray(data?.releases)) {
      const match =
        data.releases.find((r) => normalizeSemver(r?.version || r?.updateTo?.version) === version) ||
        data.releases[0]
      const rawDate = match?.updateTo?.pub_date || match?.pub_date
      const parsed = rawDate ? Date.parse(rawDate) : Number.NaN
      if (Number.isFinite(parsed)) pubDateMs = parsed
    }
    return { version, source: 'darwin_releases', pubDateMs, error: null }
  } catch (err) {
    errors.push(`darwin: ${err?.message || String(err)}`)
  }
  try {
    const res = await fetchImpl(winUrl, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const text = await res.text()
    let highest = ''
    WIN_NUPKG_RE.lastIndex = 0
    for (const m of text.matchAll(WIN_NUPKG_RE)) {
      const ver = normalizeSemver(m[1])
      if (ver && (!highest || compareSemver(ver, highest) > 0)) {
        highest = ver
      }
    }
    if (!highest) throw new Error('no AnthropicClaude nupkg version found')
    return { version: highest, source: 'win_releases', pubDateMs: null, error: null }
  } catch (err) {
    errors.push(`win: ${err?.message || String(err)}`)
  }
  return { version: '', source: null, pubDateMs: null, error: errors.join('; ') }
}

function emptyChannelState() {
  return {
    latest: null,
    previous: null,
    pubDateMs: null,
    firstSeenAtMs: null,
    fetchedAtMs: null,
    source: null,
    lastError: null,
  }
}

function applyChannelFetch(prev, result, nowMs) {
  if (!result || !result.version) {
    return {
      ...prev,
      lastError: result?.error || 'unknown fetch error',
    }
  }
  const nextVer = result.version
  if (!prev.latest) {
    return {
      latest: nextVer,
      previous: null,
      pubDateMs: result.pubDateMs ?? null,
      firstSeenAtMs: nowMs,
      fetchedAtMs: nowMs,
      source: result.source,
      lastError: null,
    }
  }
  const cmp = compareSemver(nextVer, prev.latest)
  if (cmp > 0) {
    return {
      latest: nextVer,
      previous: prev.latest,
      pubDateMs: result.pubDateMs ?? null,
      firstSeenAtMs: nowMs,
      fetchedAtMs: nowMs,
      source: result.source,
      lastError: null,
    }
  }
  // Same (or older) version reported by feed: keep existing latest/previous/firstSeenAtMs.
  return {
    ...prev,
    pubDateMs: prev.pubDateMs ?? result.pubDateMs ?? null,
    fetchedAtMs: nowMs,
    source: result.source,
    lastError: null,
  }
}

export function createClientReleaseTracker({
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  cliUrls = {},
  desktopUrls = {},
} = {}) {
  let state = {
    claude_cli: emptyChannelState(),
    claude_desktop: emptyChannelState(),
  }
  let inFlight = null
  let timer = null
  let currentIntervalMs = 0

  async function refresh() {
    if (inFlight) return inFlight
    inFlight = (async () => {
      const [cliRes, desktopRes] = await Promise.all([
        fetchLatestClaudeCliRelease({ fetchImpl, timeoutMs, ...cliUrls }),
        fetchLatestClaudeDesktopRelease({ fetchImpl, timeoutMs, ...desktopUrls }),
      ])
      const nowMs = now()
      state = {
        claude_cli: applyChannelFetch(state.claude_cli, cliRes, nowMs),
        claude_desktop: applyChannelFetch(state.claude_desktop, desktopRes, nowMs),
      }
      return getSnapshot()
    })().finally(() => {
      inFlight = null
    })
    return inFlight
  }

  function getSnapshot() {
    return {
      claude_cli: { ...state.claude_cli },
      claude_desktop: { ...state.claude_desktop },
    }
  }

  function start(refreshMinutes = DEFAULT_CLIENT_VERSION_GATE.refresh_minutes) {
    const mins = clampInt(
      refreshMinutes,
      DEFAULT_CLIENT_VERSION_GATE.refresh_minutes,
      MIN_REFRESH_MINUTES,
      MAX_REFRESH_MINUTES,
    )
    const intervalMs = mins * 60_000
    if (timer && currentIntervalMs === intervalMs) return
    stop()
    currentIntervalMs = intervalMs
    timer = setInterval(() => {
      void refresh().catch(() => {})
    }, intervalMs)
    if (typeof timer.unref === 'function') timer.unref()
    void refresh().catch(() => {})
  }

  function stop() {
    if (timer) {
      clearInterval(timer)
      timer = null
      currentIntervalMs = 0
    }
  }

  return {
    refresh,
    getSnapshot,
    start,
    stop,
  }
}

function resolveEffectiveVersion(channelState, { policy, minVersion, graceMinutes, nowMs }) {
  if (policy === 'min_version') {
    return {
      requiredVersion: normalizeSemver(minVersion),
      latestVersion: channelState?.latest || normalizeSemver(minVersion),
      inGraceWindow: false,
      source: 'configured_min_version',
    }
  }
  const latest = normalizeSemver(channelState?.latest)
  if (!latest) {
    const fallback = normalizeSemver(minVersion)
    return {
      requiredVersion: fallback,
      latestVersion: fallback,
      inGraceWindow: false,
      source: fallback ? 'static_fallback' : 'unavailable',
    }
  }
  const previous = normalizeSemver(channelState?.previous)
  if (graceMinutes > 0 && previous && compareSemver(previous, latest) < 0) {
    const anchorMs = channelState.pubDateMs ?? channelState.firstSeenAtMs
    if (anchorMs != null && nowMs - anchorMs < graceMinutes * 60_000) {
      return {
        requiredVersion: previous,
        latestVersion: latest,
        inGraceWindow: true,
        source: channelState.source || 'live_grace',
      }
    }
  }
  return {
    requiredVersion: latest,
    latestVersion: latest,
    inGraceWindow: false,
    source: channelState.source || 'live',
  }
}

/**
 * Evaluate whether an inbound Anthropic request satisfies the client release gate.
 */
export function evaluateClientVersionGate(
  headers = {},
  body = {},
  { routing = {}, releaseSnapshot = null, nowMs = Date.now(), isDesktopProbe = false } = {},
) {
  const cfg = clientVersionGateFromRouting(routing)
  if (!cfg.enabled) {
    return { action: 'allow', enabled: false, reason: 'disabled' }
  }

  const info = extractClientVersionInfo(headers, body)

  if (isDesktopProbe && !cfg.claude_desktop.gate_connection_probe) {
    return {
      action: 'allow',
      enabled: true,
      mode: cfg.mode,
      clientKind: info.kind,
      entrypoint: info.entrypoint,
      reason: 'desktop_probe_exempt',
    }
  }

  const makeOutdated = ({
    clientLabel,
    clientKind,
    currentVersion,
    requiredVersion,
    latestVersion,
    inGraceWindow,
    reason,
    upgradeHint,
  }) => ({
    action: cfg.mode === 'enforce' ? 'reject' : 'shadow',
    enabled: true,
    mode: cfg.mode,
    clientKind,
    clientLabel,
    entrypoint: info.entrypoint,
    subkind: info.subkind,
    currentVersion,
    requiredVersion,
    latestVersion: latestVersion || requiredVersion,
    inGraceWindow: Boolean(inGraceWindow),
    reason,
    upgradeHint,
  })

  // 1. Standalone Claude CLI (`cli`, `sdk-cli`, `cli-bg`)
  if (info.kind === 'claude_cli') {
    if (!cfg.claude_cli.enabled) {
      return { action: 'allow', enabled: true, mode: cfg.mode, clientKind: info.kind, reason: 'cli_gate_disabled' }
    }
    const target = resolveEffectiveVersion(releaseSnapshot?.claude_cli, {
      policy: cfg.claude_cli.policy,
      minVersion: cfg.claude_cli.min_version,
      graceMinutes: cfg.grace_minutes,
      nowMs,
    })
    if (!target.requiredVersion) {
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: info.kind,
        currentVersion: info.cliVersion,
        reason: 'latest_unavailable_fail_open',
      }
    }
    if (compareSemver(info.cliVersion, target.requiredVersion) < 0) {
      return makeOutdated({
        clientLabel: 'Claude Code CLI',
        clientKind: 'claude_cli',
        currentVersion: info.cliVersion,
        requiredVersion: target.requiredVersion,
        latestVersion: target.latestVersion,
        inGraceWindow: target.inGraceWindow,
        reason: 'cli_outdated',
        upgradeHint: '请执行 `claude update` 或升级 `@anthropic-ai/claude-code` 到最新 release 后重试。',
      })
    }
    return {
      action: 'allow',
      enabled: true,
      mode: cfg.mode,
      clientKind: 'claude_cli',
      entrypoint: info.entrypoint,
      currentVersion: info.cliVersion,
      requiredVersion: target.requiredVersion,
      latestVersion: target.latestVersion,
      inGraceWindow: target.inGraceWindow,
      reason: 'ok',
    }
  }

  // 2. Embedded Claude CLI (`claude-vscode`, `t3-code`, `orca`, `claude-jetbrains`, `sdk-ts`, `sdk-py`, etc.)
  if (info.kind === 'claude_cli_embedded') {
    if (!cfg.claude_cli.enabled) {
      return { action: 'allow', enabled: true, mode: cfg.mode, clientKind: info.kind, reason: 'cli_gate_disabled' }
    }
    const target = resolveEffectiveVersion(releaseSnapshot?.claude_cli, {
      policy: cfg.claude_cli.policy,
      minVersion: cfg.claude_cli.min_version,
      graceMinutes: cfg.grace_minutes,
      nowMs,
    })
    if (!target.requiredVersion) {
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: info.kind,
        currentVersion: info.cliVersion,
        reason: 'latest_unavailable_fail_open',
      }
    }
    const floorVersion =
      cfg.claude_cli.policy === 'latest' && cfg.claude_cli.max_embedded_patch_lag > 0
        ? subtractPatchLag(target.requiredVersion, cfg.claude_cli.max_embedded_patch_lag)
        : target.requiredVersion
    if (compareSemver(info.cliVersion, floorVersion) < 0) {
      return makeOutdated({
        clientLabel: `Claude Code (${info.entrypoint || 'embedded'})`,
        clientKind: 'claude_cli_embedded',
        currentVersion: info.cliVersion,
        requiredVersion: floorVersion,
        latestVersion: target.latestVersion,
        inGraceWindow: target.inGraceWindow,
        reason: 'embedded_cli_outdated',
        upgradeHint: '请将当前 Claude Code 客户端/扩展升级到最新 release 后重试。',
      })
    }
    return {
      action: 'allow',
      enabled: true,
      mode: cfg.mode,
      clientKind: 'claude_cli_embedded',
      entrypoint: info.entrypoint,
      currentVersion: info.cliVersion,
      requiredVersion: floorVersion,
      latestVersion: target.latestVersion,
      inGraceWindow: target.inGraceWindow,
      reason: 'ok',
    }
  }

  // 3. Claude Desktop
  if (info.kind === 'claude_desktop') {
    if (!cfg.claude_desktop.enabled) {
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: info.kind,
        reason: 'desktop_gate_disabled',
      }
    }
    // 3a. Request carries an explicit Claude Desktop app version (`anthropic-client-version` or Electron UA `Claude/A.B.C`)
    if (info.desktopVersion) {
      const target = resolveEffectiveVersion(releaseSnapshot?.claude_desktop, {
        policy: cfg.claude_desktop.policy,
        minVersion: cfg.claude_desktop.min_version,
        graceMinutes: cfg.grace_minutes,
        nowMs,
      })
      if (!target.requiredVersion) {
        return {
          action: 'allow',
          enabled: true,
          mode: cfg.mode,
          clientKind: 'claude_desktop',
          currentVersion: info.desktopVersion,
          reason: 'latest_unavailable_fail_open',
        }
      }
      if (compareSemver(info.desktopVersion, target.requiredVersion) < 0) {
        return makeOutdated({
          clientLabel: 'Claude Desktop',
          clientKind: 'claude_desktop',
          currentVersion: info.desktopVersion,
          requiredVersion: target.requiredVersion,
          latestVersion: target.latestVersion,
          inGraceWindow: target.inGraceWindow,
          reason: 'desktop_outdated',
          upgradeHint: '请将 Claude Desktop 客户端升级到最新 release 后重试。',
        })
      }
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: 'claude_desktop',
        entrypoint: info.entrypoint,
        currentVersion: info.desktopVersion,
        requiredVersion: target.requiredVersion,
        latestVersion: target.latestVersion,
        inGraceWindow: target.inGraceWindow,
        reason: 'ok',
      }
    }

    // 3b. Headless Desktop (`claude-desktop-3p` / `claude-desktop` / headerless `local-agent`):
    //     only carries embedded `claude-cli/<ver>`.
    const embeddedPolicy = cfg.claude_desktop.embedded_cli_policy
    if (embeddedPolicy === 'off' || !info.cliVersion) {
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: 'claude_desktop',
        entrypoint: info.entrypoint,
        currentVersion: info.cliVersion,
        reason: 'desktop_embedded_cli_exempt',
      }
    }
    let floorVersion = ''
    let latestCli = ''
    let inGraceWindow = false
    if (embeddedPolicy === 'min_version') {
      floorVersion = cfg.claude_desktop.min_embedded_cli
      latestCli = releaseSnapshot?.claude_cli?.latest || floorVersion
    } else {
      const cliTarget = resolveEffectiveVersion(releaseSnapshot?.claude_cli, {
        policy: cfg.claude_cli.policy,
        minVersion: cfg.claude_cli.min_version,
        graceMinutes: cfg.grace_minutes,
        nowMs,
      })
      latestCli = cliTarget.latestVersion
      inGraceWindow = cliTarget.inGraceWindow
      if (cliTarget.requiredVersion) {
        floorVersion =
          embeddedPolicy === 'lag'
            ? subtractPatchLag(cliTarget.requiredVersion, cfg.claude_desktop.max_cli_patch_lag)
            : cliTarget.requiredVersion
      }
    }
    if (!floorVersion) {
      return {
        action: 'allow',
        enabled: true,
        mode: cfg.mode,
        clientKind: 'claude_desktop',
        currentVersion: info.cliVersion,
        reason: 'latest_unavailable_fail_open',
      }
    }
    if (compareSemver(info.cliVersion, floorVersion) < 0) {
      const desktopLatest = normalizeSemver(releaseSnapshot?.claude_desktop?.latest)
      const desktopHint = desktopLatest
        ? `请将 Claude Desktop 升级到最新 release (${desktopLatest}) 后重试。`
        : '请将 Claude Desktop 升级到最新 release 后重试。'
      return makeOutdated({
        clientLabel: 'Claude Desktop',
        clientKind: 'claude_desktop',
        currentVersion: info.cliVersion,
        requiredVersion: floorVersion,
        latestVersion: latestCli || floorVersion,
        inGraceWindow,
        reason: 'desktop_embedded_cli_outdated',
        upgradeHint: desktopHint,
      })
    }
    return {
      action: 'allow',
      enabled: true,
      mode: cfg.mode,
      clientKind: 'claude_desktop',
      entrypoint: info.entrypoint,
      currentVersion: info.cliVersion,
      requiredVersion: floorVersion,
      latestVersion: latestCli || floorVersion,
      inGraceWindow,
      reason: 'ok',
    }
  }

  // 4. Unknown client version (non-Claude-CLI / non-Claude-Desktop)
  if (cfg.reject_unknown_version) {
    return makeOutdated({
      clientLabel: 'Claude 客户端',
      clientKind: 'unknown',
      currentVersion: 'unknown',
      requiredVersion: normalizeSemver(releaseSnapshot?.claude_cli?.latest) || 'latest',
      latestVersion: normalizeSemver(releaseSnapshot?.claude_cli?.latest) || 'latest',
      inGraceWindow: false,
      reason: 'unknown_client_version',
      upgradeHint: '无法识别客户端版本，请使用最新版官方 Claude Code CLI 或 Claude Desktop。',
    })
  }
  return {
    action: 'allow',
    enabled: true,
    mode: cfg.mode,
    clientKind: 'unknown',
    reason: 'unknown_client_exempt',
  }
}

export function clientVersionOutdatedError(result = {}) {
  const label = result.clientLabel || 'Claude 客户端'
  const current = result.currentVersion || 'unknown'
  const required = result.requiredVersion || 'latest'
  const latest = result.latestVersion || required
  const hint = result.upgradeHint || '请升级客户端到最新 release 后重试。'
  const versionDetail =
    current === 'unknown'
      ? `无法识别当前 ${label} 版本，要求最新 release (${latest})。`
      : required !== latest
        ? `当前 ${label} 版本 (${current}) 已过旧，最低要求 ${required}（最新 release ${latest}）。`
        : `当前 ${label} 版本 (${current}) 不是最新 release (${latest})。`

  return makeError({
    type: ErrorType.PERMISSION,
    code: ErrorCode.CLIENT_VERSION_OUTDATED,
    message: `${versionDetail}${hint}`,
    status: 403,
    details: {
      client: result.clientKind || 'unknown',
      entrypoint: result.entrypoint || undefined,
      current_version: current,
      required_version: required,
      latest_version: latest,
      reason: result.reason || 'client_version_outdated',
    },
  })
}

export function buildClientReleasesPayload(trackerSnapshot, routing = {}, nowMs = Date.now()) {
  const cfg = clientVersionGateFromRouting(routing)
  const cliEffective = resolveEffectiveVersion(trackerSnapshot?.claude_cli, {
    policy: cfg.claude_cli.policy,
    minVersion: cfg.claude_cli.min_version,
    graceMinutes: cfg.grace_minutes,
    nowMs,
  })
  const desktopEffective = resolveEffectiveVersion(trackerSnapshot?.claude_desktop, {
    policy: cfg.claude_desktop.policy,
    minVersion: cfg.claude_desktop.min_version,
    graceMinutes: cfg.grace_minutes,
    nowMs,
  })
  const embeddedCliFloor =
    cfg.claude_cli.policy === 'latest' && cliEffective.requiredVersion
      ? subtractPatchLag(cliEffective.requiredVersion, cfg.claude_cli.max_embedded_patch_lag)
      : cliEffective.requiredVersion
  const desktopEmbeddedFloor =
    cfg.claude_desktop.embedded_cli_policy === 'min_version'
      ? cfg.claude_desktop.min_embedded_cli
      : cfg.claude_desktop.embedded_cli_policy === 'lag' && cliEffective.requiredVersion
        ? subtractPatchLag(cliEffective.requiredVersion, cfg.claude_desktop.max_cli_patch_lag)
        : cfg.claude_desktop.embedded_cli_policy === 'latest'
          ? cliEffective.requiredVersion
          : ''

  return {
    config: cfg,
    claude_cli: {
      latest: trackerSnapshot?.claude_cli?.latest || null,
      previous: trackerSnapshot?.claude_cli?.previous || null,
      effective_required: cliEffective.requiredVersion || null,
      embedded_floor: embeddedCliFloor || null,
      in_grace_window: cliEffective.inGraceWindow,
      source: trackerSnapshot?.claude_cli?.source || null,
      fetched_at: trackerSnapshot?.claude_cli?.fetchedAtMs
        ? new Date(trackerSnapshot.claude_cli.fetchedAtMs).toISOString()
        : null,
      last_error: trackerSnapshot?.claude_cli?.lastError || null,
    },
    claude_desktop: {
      latest: trackerSnapshot?.claude_desktop?.latest || null,
      previous: trackerSnapshot?.claude_desktop?.previous || null,
      effective_required: desktopEffective.requiredVersion || null,
      embedded_cli_floor: desktopEmbeddedFloor || null,
      in_grace_window: desktopEffective.inGraceWindow,
      pub_date: trackerSnapshot?.claude_desktop?.pubDateMs
        ? new Date(trackerSnapshot.claude_desktop.pubDateMs).toISOString()
        : null,
      source: trackerSnapshot?.claude_desktop?.source || null,
      fetched_at: trackerSnapshot?.claude_desktop?.fetchedAtMs
        ? new Date(trackerSnapshot.claude_desktop.fetchedAtMs).toISOString()
        : null,
      last_error: trackerSnapshot?.claude_desktop?.lastError || null,
    },
  }
}
