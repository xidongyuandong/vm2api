import { randomUUID } from 'node:crypto'
import assert from 'node:assert/strict'
import test from 'node:test'
import { analyzePoints, pointCandidates } from '../../src/lib/admin/recovery-points.mjs'

const path = 'messages[17].content[3]'
const hint = { kind: 'logs', paragraph: 2, sentence: 1, match: 'DO_NOT_SEND' }
const after = { role: 'user', type: 'text', chars: 2319, signals: ['文件路径', '外部命令', '未知'] }
const changed = { path, action: 'changed', before: { signals: ['文件路径'] }, after }
const report = { status: 'compared', prompts: [{ path, hints: [hint] }], changes: [changed] }
const points = pointCandidates(report)
const config = { endpoint: 'https://example.invalid/v1/responses', apiKey: randomUUID(), model: 'fixture' }
const reply = (result, terminal = 'response.completed') =>
  new Response(
    [{ type: 'response.output_text.delta', delta: JSON.stringify(result) }, { type: terminal }]
      .map((event) => 'data: ' + JSON.stringify(event) + '\r\n\r\n')
      .join('') + 'data: [DONE]\n\n'
  )

test('review points keep sentence context locally, skip unchanged signals and omit excerpts', () => {
  assert.deepEqual(
    points.map((p) => p.code),
    ['logs']
  )
  assert.equal(points[0].paragraph, 2)
  assert.equal(points[0].path, path)
  assert.match(points[0].replacement, /错误码/)
  assert.doesNotMatch(JSON.stringify(points), /DO_NOT_SEND|未知/)
  assert.deepEqual(
    pointCandidates({ ...report, prompts: [{ path, hints: [{ ...hint, match: undefined }] }] }),
    points
  )
})

test('points need a unique changed editable user text block with evidence', () => {
  for (const changes of [
    [],
    [changed, changed],
    [{ ...changed, action: 'moved' }],
    [{ ...changed, action: 'removed' }],
    [{ ...changed, after: { ...after, type: 'tool_result' } }],
    [{ ...changed, after: { ...after, role: 'assistant' } }],
    [{ ...changed, path: 'messages[1].content[0]' }],
  ])
    assert.deepEqual(pointCandidates({ ...report, changes }), [])
  assert.deepEqual(pointCandidates({ ...report, prompts: [] }), [])
  assert.deepEqual(pointCandidates({ ...report, prompts: [{ path, hints: [] }] }), [])
  assert.deepEqual(pointCandidates({ ...report, prompts: [{ path, hints: [hint, hint] }] }), points)
  assert.deepEqual(pointCandidates({ ...report, status: 'local' }), [])
  assert.deepEqual(
    pointCandidates({
      ...report,
      prompts: [{ path, hints: [] }],
      changes: [{ ...changed, after: { ...after, signals: [] } }],
    }),
    []
  )
})

test('one anonymous request can select different points for different events and return no finding', async () => {
  let calls = 0
  const batches = [[{ ...points[0], title: 'DO_NOT_SEND', match: hint.match }], [...points, { code: 'privacy' }]]
  const result = await analyzePoints(config, batches, async (url, init) => {
    calls++
    assert.equal(url.href, config.endpoint)
    assert.equal(init.redirect, 'error')
    assert.equal(init.headers.authorization, 'Bearer ' + config.apiKey)
    assert.doesNotMatch(init.body, /DO_NOT_SEND|2319|messages\[/)
    assert.equal(init.body.includes(config.apiKey), false)
    const body = JSON.parse(init.body)
    assert.equal(body.store, false)
    assert.equal(body.text.format.strict, true)
    assert.deepEqual(
      JSON.parse(body.input).map((row) => row.map((p) => p.index)),
      [[0], [0, 1]]
    )
    return reply({ selections: [[], [1]] })
  })
  assert.equal(calls, 1)
  assert.deepEqual(result, [[], [1]])
})

test('invalid outputs, missing rows, duplicate or cross-row pointers and incomplete responses fail closed', async () => {
  for (const selections of [[], [[0]], [[0, 0], []], [[1], []], [[-1], []], [['0'], []], [[], [2]], [null, []]]) {
    await assert.rejects(analyzePoints(config, [[points[0]], points], async () => reply({ selections })))
  }
  for (const terminal of ['response.failed', 'response.incomplete', 'response.created', 'error']) {
    await assert.rejects(analyzePoints(config, [points], async () => reply({ selections: [[]] }, terminal)))
  }
  await assert.rejects(
    analyzePoints(config, [points], async () => reply({ selections: [[]], advice: 'untrusted' }))
  )
  await assert.rejects(analyzePoints(config, [points], async () => new Response(null, { status: 503 })))
})

test('untrusted categories, excessive batch sizes and invalid endpoints do not make requests', async () => {
  let called = false
  const send = () => {
    called = true
  }
  for (const batch of [[], [[]], [[{ code: '__proto__' }]], Array(9).fill(points), [Array(13).fill(points[0])]]) {
    await assert.rejects(analyzePoints(config, batch, send))
  }
  await assert.rejects(
    analyzePoints({ ...config, endpoint: 'http://example.invalid/v1/responses' }, [points], send)
  )
  assert.equal(called, false)
})

test('official refusal without a category remains distinct from a gateway fallback', async () => {
  const { captureRefusal } = await import('../../src/lib/admin/recovery-evidence.mjs')
  for (const [category, label] of [
    [null, 'unnamed'],
    [undefined, 'missing'],
    ['other_value', 'unknown'],
    ['bio', 'bio'],
  ]) {
    const bag = {}
    captureRefusal(bag, { body: { stop_reason: 'refusal', stop_details: { type: 'refusal', category } } })
    assert.equal(bag.recoveryBlocks.category, label)
  }
  const bag = {}
  captureRefusal(bag, { body: { stop_reason: 'end_turn', stop_details: { type: 'refusal', category: 'bio' } } })
  assert.equal(bag.recoveryBlocks, undefined)
})
