import {
  DEFAULT_COUNT_TOKENS_MODE,
  SESSION_IDLE_TTL_SECONDS_DEFAULT,
  SESSION_IDLE_TTL_SECONDS_MAX,
  SESSION_IDLE_TTL_SECONDS_MIN,
  TOOL_RESULT_PRUNE_CACHE_MIB_DEFAULT,
  TOOL_RESULT_PRUNE_CACHE_MIB_OPTIONS,
  type CountTokensMode,
  type ToolResultPruneCacheMib,
} from '@/types/panel-routing'

/** `routing.compatibility.count_tokens`：缺省开，只有显式 false 才关。 */
export function countTokensEnabledFromCompat(
  compat: Record<string, unknown> | undefined
): boolean {
  return compat?.count_tokens !== false
}

/** `routing.compatibility.count_tokens_mode`：固定 local，兼容旧值 calibrated / passthrough 并保存归一化。 */
export function countTokensModeFromCompat(
  _compat: Record<string, unknown> | undefined
): CountTokensMode {
  return DEFAULT_COUNT_TOKENS_MODE
}

/** `routing.compatibility.cch_enabled`：缺省开，只有显式 false 才关。 */
export function cchEnabledFromCompat(
  compat: Record<string, unknown> | undefined
): boolean {
  return compat?.cch_enabled !== false
}
/** `routing.compatibility.cc_entrypoint`：只有显式 sdk-cli 离开 cli 缺省。 */
export function ccEntrypointFromCompat(
  compat: Record<string, unknown> | undefined
): 'sdk-cli' | 'cli' {
  return compat?.cc_entrypoint === 'sdk-cli' ? 'sdk-cli' : 'cli'
}

/** `routing.compatibility.thinking_display`：缺省 summarized，显式 passthrough 才关。 */
export function thinkingDisplayFromCompat(
  compat: Record<string, unknown> | undefined
): 'summarized' | 'passthrough' {
  return compat?.thinking_display === 'passthrough'
    ? 'passthrough'
    : 'summarized'
}

/** `routing.compatibility.preserve_pruned_tool_results`：缺省关，显式 true 才开。 */
export function preservePrunedToolResultsFromCompat(
  compat: Record<string, unknown> | undefined
): boolean {
  return compat?.preserve_pruned_tool_results === true
}

/** `routing.compatibility.tool_result_prune_cache_mib`：16 / 32 / 64 / 128，缺省 32。 */
export function toolResultPruneCacheMibFromCompat(
  compat: Record<string, unknown> | undefined
): ToolResultPruneCacheMib {
  const value = compat?.tool_result_prune_cache_mib
  if (
    typeof value === 'number' &&
    (TOOL_RESULT_PRUNE_CACHE_MIB_OPTIONS as readonly number[]).includes(value)
  ) {
    return value as ToolResultPruneCacheMib
  }
  return TOOL_RESULT_PRUNE_CACHE_MIB_DEFAULT
}

export type ClientVersionGateConfig = {
  enabled: boolean
  mode: 'shadow' | 'enforce'
  grace_minutes: number
  refresh_minutes: number
  claude_cli: {
    enabled: boolean
    policy: 'latest' | 'min_version'
    min_version: string
    max_embedded_patch_lag: number
  }
  claude_desktop: {
    enabled: boolean
    policy: 'latest' | 'min_version'
    min_version: string
    embedded_cli_policy: 'lag' | 'latest' | 'min_version' | 'off'
    max_cli_patch_lag: number
    min_embedded_cli: string
    gate_connection_probe: boolean
  }
  reject_unknown_version: boolean
}

function clampGateInt(
  raw: unknown,
  fallback: number,
  min: number,
  max: number
): number {
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.max(min, Math.min(max, Math.trunc(n)))
}

/** `routing.compatibility.client_version_gate`：默认关，开启后默认 shadow + 60 分钟宽限期 + 内嵌 5 patch 容忍。 */
export function clientVersionGateFromCompat(
  compat: Record<string, unknown> | undefined
): ClientVersionGateConfig {
  const raw =
    compat?.client_version_gate &&
    typeof compat.client_version_gate === 'object' &&
    !Array.isArray(compat.client_version_gate)
      ? (compat.client_version_gate as Record<string, unknown>)
      : {}
  const cli =
    raw.claude_cli &&
    typeof raw.claude_cli === 'object' &&
    !Array.isArray(raw.claude_cli)
      ? (raw.claude_cli as Record<string, unknown>)
      : {}
  const desktop =
    raw.claude_desktop &&
    typeof raw.claude_desktop === 'object' &&
    !Array.isArray(raw.claude_desktop)
      ? (raw.claude_desktop as Record<string, unknown>)
      : {}
  const embeddedPolicy = String(desktop.embedded_cli_policy ?? 'lag')
  return {
    enabled: raw.enabled === true,
    mode: raw.mode === 'enforce' ? 'enforce' : 'shadow',
    grace_minutes: clampGateInt(raw.grace_minutes, 60, 0, 1440),
    refresh_minutes: clampGateInt(raw.refresh_minutes, 10, 1, 1440),
    claude_cli: {
      enabled: cli.enabled !== false,
      policy: cli.policy === 'min_version' ? 'min_version' : 'latest',
      min_version:
        typeof cli.min_version === 'string' ? cli.min_version.trim() : '',
      max_embedded_patch_lag: clampGateInt(
        cli.max_embedded_patch_lag,
        5,
        0,
        500
      ),
    },
    claude_desktop: {
      enabled: desktop.enabled !== false,
      policy: desktop.policy === 'min_version' ? 'min_version' : 'latest',
      min_version:
        typeof desktop.min_version === 'string'
          ? desktop.min_version.trim()
          : '',
      embedded_cli_policy:
        embeddedPolicy === 'latest' ||
        embeddedPolicy === 'min_version' ||
        embeddedPolicy === 'off'
          ? embeddedPolicy
          : 'lag',
      max_cli_patch_lag: clampGateInt(desktop.max_cli_patch_lag, 5, 0, 500),
      min_embedded_cli:
        typeof desktop.min_embedded_cli === 'string'
          ? desktop.min_embedded_cli.trim()
          : '',
      gate_connection_probe: desktop.gate_connection_probe === true,
    },
    reject_unknown_version: raw.reject_unknown_version === true,
  }
}

/** `routing.inference.session_idle_ttl_seconds`：kernel 原生 sticky 槽空闲，默认 600。 */
export function sessionIdleTtlFromInference(
  inference: Record<string, unknown> | undefined
): number {
  const n = Number(inference?.session_idle_ttl_seconds)
  if (
    !Number.isInteger(n) ||
    n < SESSION_IDLE_TTL_SECONDS_MIN ||
    n > SESSION_IDLE_TTL_SECONDS_MAX
  ) {
    return SESSION_IDLE_TTL_SECONDS_DEFAULT
  }
  return n
}
