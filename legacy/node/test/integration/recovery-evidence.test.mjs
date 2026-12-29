import test from 'node:test'
import assert from 'node:assert/strict'
import { mac, observeFinal, steps, summarizeBlocks } from '../../src/lib/admin/recovery-evidence.mjs'
import { capOutboundBody } from '../../src/lib/protocol/outbound-snapshot.mjs'

const cfg = { owner: 'private-user', secret: 'b'.repeat(64) }
const message = (content) => ({ role: 'user', content })
const body = (list) => ({ model: 'claude-test', messages: list.map(message) })
const path = (n) => 'messages[' + n + '].content[0]'
const common = {
  user_id: cfg.owner,
  session_id: 'private-session',
  inbound_device_id: 'private-device',
  api_key_id: 'private-key',
  outbound_session_id: 'private-outbound',
  model: 'claude-test',
  upstream_model: 'claude-test',
  final_account_id: 'private-account',
  attempt_count: 1,
  duration_ms: 20,
}
async function compare(left, right, { previous = {}, current = {}, wrongScope = false } = {}) {
  const a = {
    ...common,
    request_id: 'previous',
    created_at: '2026-12-10T12:01:00.000Z',
    final_state: 'verified',
    ...previous,
  }
  const b = {
    ...common,
    request_id: 'current',
    created_at: '2026-12-10T12:02:00.000Z',
    final_state: 'rejected',
    n: 2,
    ...current,
  }
  function saved(row, list) {
    return {
      request_id: row.request_id,
      scope_hash: mac(cfg, [row.user_id, row.api_key_id, row.session_id, row.inbound_device_id, row.request_id]),
      snapshot: { final: summarizeBlocks(cfg, body(list)) },
    }
  }
  const pool = {
    query: async (sql) => {
      if (sql.includes('FROM usage_logs')) return { rows: [b, a] }
      if (sql.includes('FROM recovery_blocks'))
        return { rows: [saved(wrongScope ? { ...a, user_id: 'other' } : a, left), saved(b, right)] }
      return { rows: [] }
    },
  }
  return steps(pool, cfg, b)
}

test('matching digests at a different location are moves, not edits or removals', async () => {
  const report = await compare(['private-A', 'private-B'], ['private-new', 'private-B', 'private-A'])
  assert.deepEqual(report.comparison, {
    sameAccount: true,
    sameModel: true,
    previousVerified: true,
    positiveMatches: 2,
  })
  assert.equal(report.changes.length, 2)
  const moved = report.changes.find((c) => c.action === 'moved')
  assert.equal(moved.from, path(0))
  assert.equal(moved.path, path(2))
  assert.equal(report.changes[0].action, 'added')
  assert.equal(report.changes[0].path, path(0))
  assert.doesNotMatch(JSON.stringify(report), /private|[a-f0-9]{64}/)
})
test('unchanged positions take priority over duplicate content and reciprocal moves', async () => {
  const report = await compare(['a', 'a', 'b'], ['b', 'a', 'a', 'a'])
  assert.equal(report.comparison.positiveMatches, 3)
  assert.equal(report.changes.filter((c) => c.action === 'moved').length, 2)
  assert.equal(report.changes.filter((c) => c.action === 'added').length, 1)
  assert.ok(report.changes.every((c) => c.path !== path(1) && c.from !== path(1)))
})
test('incomplete account/model or a non-successful baseline permits only limited comparison', async () => {
  for (const [previous, field, value] of [
    [{ final_account_id: 'private-other' }, 'sameAccount', false],
    [{ final_account_id: null }, 'sameAccount', null],
    [{ final_account_id: 'private-account', vm_id: 'private-account' }, 'sameAccount', null],
    [{ upstream_model: 'claude-other' }, 'sameModel', false],
    [{ upstream_model: null }, 'sameModel', null],
    [{ upstream_model: '—' }, 'sameModel', null],
    [{ final_state: null }, 'previousVerified', null],
    [{ final_state: 'rejected' }, 'previousVerified', false],
  ]) {
    const report = await compare(['same', 'x'], ['same', 'y'], { previous })
    assert.equal(report.status, 'compared')
    assert.equal(report.comparison[field], value)
    assert.equal(report.comparison.positiveMatches, 0)
    assert.match(report.note, /仅展示变化/)
    assert.doesNotMatch(JSON.stringify(report), /private/)
  }
})
test('wrong scope, cross-session, retry, uncertain chronology or empty final report cannot establish a pair', async () => {
  for (const args of [
    { wrongScope: true },
    { previous: { outbound_session_id: 'other' } },
    { previous: { attempt_count: 2 } },
    { current: { duration_ms: 61000 } },
    { current: { duration_ms: null } },
    { current: { duration_ms: -1 } },
  ]) {
    assert.equal((await compare(['a'], ['b'], args)).status, 'unavailable')
  }
  assert.equal((await compare([[]], ['b'])).status, 'unavailable')
})
test('moving a block never duplicates it in the unchanged count, even when the display is capped', async () => {
  const left = Array.from({ length: 32 }, (_, i) => 'private-' + i)
  const report = await compare(left, ['private-added', ...left])
  assert.equal(report.changes.length, 24)
  assert.equal(report.changes[0].action, 'added')
  assert.equal(report.omitted, 9)
  assert.equal(report.comparison.positiveMatches, 32)
  assert.doesNotMatch(JSON.stringify(report), /private|[a-f0-9]{64}/)
})
test('only the pilot can read a complete final report before secondary log truncation', () => {
  const long = body(['private'.repeat(6500)])
  const capped = capOutboundBody(long)
  assert.equal(typeof capped, 'string')
  let reads = 0
  function extra(data) {
    return Object.defineProperty({ body: capped, body_truncated: true }, 'readUncapped', {
      value: () => {
        reads++
        return data
      },
    })
  }
  assert.equal(observeFinal(extra(long), 'other', cfg), null)
  assert.equal(reads, 0)
  for (const data of [long, JSON.stringify(long)]) {
    const blocks = observeFinal(extra(data), cfg.owner, cfg)
    assert.equal(blocks[0].info.chars, 45500)
    assert.doesNotMatch(JSON.stringify(blocks), /private/)
  }
  assert.equal(reads, 2)
  assert.equal(observeFinal({ body: capped, body_truncated: true }, cfg.owner, cfg), null)
  assert.equal(observeFinal(extra({ ...long, _truncated: true }), cfg.owner, cfg), null)
  assert.equal(observeFinal(extra(body(['a'.repeat(2 ** 21)])), cfg.owner, cfg), null)
  assert.equal(observeFinal(extra('{"model":'), cfg.owner, cfg), null)
})
