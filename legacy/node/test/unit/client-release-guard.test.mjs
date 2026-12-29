import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildClientReleasesPayload,
  clientVersionGateFromRouting,
  clientVersionOutdatedError,
  evaluateClientVersionGate,
  mergeClientVersionGatePatch,
  validateClientVersionGateConfig,
} from '../../src/lib/identity/client-release-guard.mjs'

test('clientVersionGateFromRouting defaults to disabled shadow mode and validates cleanly', () => {
  const cfg = clientVersionGateFromRouting({})
  assert.equal(cfg.enabled, false)
  assert.equal(cfg.mode, 'shadow')
  assert.deepEqual(validateClientVersionGateConfig(cfg), [])
})

test('evaluateClientVersionGate allows all traffic when disabled and shadows or rejects outdated CLI when enabled', () => {
  const headers = { 'user-agent': 'claude-cli/2.1.300 (external, cli)' }
  const snapshot = {
    claude_cli: { latest: '2.1.350', previous: '2.1.349', fetchedAt: '2026-12-29T00:00:00.000Z', changedAt: '2026-12-28T00:00:00.000Z' },
    claude_desktop: { latest: '1.3.0', previous: '1.2.9', fetchedAt: '2026-12-29T00:00:00.000Z', changedAt: '2026-12-28T00:00:00.000Z' },
  }

  const off = evaluateClientVersionGate(headers, {}, { routing: {}, releaseSnapshot: snapshot })
  assert.equal(off.action, 'allow')

  const shadowRouting = {
    compatibility: {
      client_version_gate: mergeClientVersionGatePatch({}, { enabled: true, mode: 'shadow', grace_minutes: 0 }),
    },
  }
  const shadow = evaluateClientVersionGate(headers, {}, { routing: shadowRouting, releaseSnapshot: snapshot })
  assert.equal(shadow.action, 'shadow')

  const enforceRouting = {
    compatibility: {
      client_version_gate: mergeClientVersionGatePatch({}, { enabled: true, mode: 'enforce', grace_minutes: 0 }),
    },
  }
  const rejected = evaluateClientVersionGate(headers, {}, { routing: enforceRouting, releaseSnapshot: snapshot })
  assert.equal(rejected.action, 'reject')
  const err = clientVersionOutdatedError(rejected)
  assert.equal(err.status, 403)
  assert.equal(err.body?.error?.code, 'client_version_outdated')

  const fresh = evaluateClientVersionGate(
    { 'user-agent': 'claude-cli/2.1.350 (external, cli)' },
    {},
    { routing: enforceRouting, releaseSnapshot: snapshot },
  )
  assert.equal(fresh.action, 'allow')

  const payload = buildClientReleasesPayload(snapshot, enforceRouting)
  assert.equal(payload.claude_cli.latest, '2.1.350')
  assert.equal(payload.config.enabled, true)
})
