import test from 'node:test'
import assert from 'node:assert/strict'
import { runCli } from '../../../../deploy/recovery-worker/cli.mjs'
import { validateReport, prepareEvidence, createQueue } from '../../src/lib/admin/recovery-deep.mjs'
const evidence = {
  source: 'worker',
  status: 'compared',
  current: { step: 9 },
  previous: { step: 8 },
  comparison: { sameAccount: true, sameModel: true, previousVerified: true, positiveMatches: 1 },
  changes: [
    {
      path: 'messages[12].content[1]',
      action: 'added',
      after: { role: 'user', type: 'text', chars: 13, signals: [], raw: 'NEVER_SHARE' },
      why: 'NEVER_SHARE',
    },
  ],
}
const output = { findings: [{ index: 0, kind: 'input', counter: 'context' }], advice: 'compare' }
test('allowlisted metadata only, referenced candidates, no authority', () => {
  const packet = prepareEvidence(evidence)
  assert.doesNotMatch(JSON.stringify(packet), /NEVER_SHARE/)
  assert.equal(validateReport(packet, output).findings[0].path, evidence.changes[0].path)
  for (const bad of [
    { ...output, unlock: true },
    { findings: [{ index: 13, kind: 'input', counter: 'context' }], advice: 'compare' },
    { findings: [{ index: 0, kind: 'tool', counter: 'context' }], advice: 'compare' },
  ])
    assert.throws(() => validateReport(packet, bad))
  assert.equal(prepareEvidence({ ...evidence, source: 'fake' }), null)
  assert.equal(prepareEvidence({ ...evidence, status: 'local' }), null)
})
test('deduplication, private polling, queue limit and no retry', async () => {
  let count = 0,
    finish
  const q = createQueue(async () => {
    count++
    await new Promise((r) => {
      finish = r
    })
    return output
  })
  const packet = prepareEvidence(evidence)
  const first = q.start('subject', packet)
  assert.equal(q.start('subject', packet).job, first.job)
  assert.equal(q.read('foreign', first.job).status, 'unavailable')
  assert.equal(q.start('second', packet).status, 'unavailable')
  await new Promise(setImmediate)
  finish()
  await new Promise(setImmediate)
  assert.equal(q.read('subject', first.job).status, 'done')
  assert.equal(count, 1)
})
test('real isolated Codex CLI loads the packaged skill for an offline server', { timeout: 30000 }, async () => {
  const packet = prepareEvidence(evidence)
  let requests = 0
  const actual = await runCli(packet, async (payload, res) => {
    requests++
    assert.match(JSON.stringify(payload.input), /VMREC-DIAG-01/)
    assert.doesNotMatch(JSON.stringify(payload.input), /NEVER_SHARE/)
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    const item = {
      type: 'message',
      id: 'msg_1',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: JSON.stringify(output), annotations: [] }],
    }
    for (const event of [
      { type: 'response.created', response: { id: 'resp_1' } },
      { type: 'response.output_item.done', output_index: 0, item },
      {
        type: 'response.completed',
        response: {
          id: 'resp_1',
          status: 'completed',
          output: [item],
          usage: { input_tokens: 10, output_tokens: 10, total_tokens: 20 },
        },
      },
    ])
      res.write('event: ' + event.type + '\ndata: ' + JSON.stringify(event) + '\n\n')
    res.end()
  })
  assert.deepEqual(actual, output)
  assert.equal(requests, 1)
})
test('the real transport exposes large complete reports only when explicitly attested', async () => {
  const { reportedBody } = await import('../../src/lib/transport/go-worker-client.mjs')
  const { observeFinal } = await import('../../src/lib/admin/recovery-evidence.mjs')
  const cfg = { owner: 'pilot', secret: 'fixture' }
  const body = { model: 'claude-test', messages: [{ role: 'user', content: 'x'.repeat(50000) + 'private_tail' }] }
  for (const body_truncated of [true, false, undefined]) {
    const meta = reportedBody({ body, body_truncated })
    assert.equal(meta.body_truncated, true)
    assert.doesNotMatch(JSON.stringify(meta), /private_tail/)
    assert.equal(observeFinal(meta, 'foreign', cfg), null)
    const result = observeFinal(meta, 'pilot', cfg)
    if (body_truncated === false) assert.equal(result[0].info.chars, 50012)
    else assert.equal(result, null)
  }
})
test('missing Skill cannot trigger a model call', async () => {
  await assert.rejects(
    runCli(prepareEvidence(evidence), () => assert.fail(), new URL('./missing-skill.md', import.meta.url)),
    /ENOENT/,
  )
})
import { createWorker } from '../../../../deploy/recovery-worker/bridge.mjs'
import { executeDeep } from '../../src/lib/admin/recovery-deep.mjs'
import { randomUUID } from 'node:crypto'
test('real CLI, socket and schema bridge only the pinned skill and evidence', { timeout: 35000 }, async () => {
  const path = '/tmp/' + randomUUID() + '.sock'
  const server = createWorker()
  await new Promise((ok) => server.listen(path, ok))
  let calls = 0
  const endpoint = 'https://provider.invalid/v1/responses'
  try {
    const cfg = { model: 'fixture', endpoint, apiKey: 'fixture-key' }
    const result = await executeDeep(
      cfg,
      prepareEvidence(evidence),
      AbortSignal.timeout(30000),
      async (url, options) => {
        calls++
        const body = JSON.parse(options.body)
        assert.equal(url.href, endpoint)
        assert.equal(body.store, false)
        assert.equal(body.text.format.strict, true)
        assert.match(body.instructions, /VMREC-DIAG-01/)
        assert.doesNotMatch(options.body, /NEVER_SHARE|fixture-key|environment_context|\.codex|developer_message/)
        return new Response(
          'data: ' +
            JSON.stringify({ type: 'response.output_text.delta', delta: JSON.stringify(output) }) +
            '\n\ndata: {"type":"response.completed"}\n\n',
        )
      },
      path,
    )
    assert.deepEqual(result, output)
    assert.equal(calls, 1)
  } finally {
    server.close()
  }
})
test('worker down and invalid report both fail closed without auto retry', async () => {
  await assert.rejects(
    executeDeep(
      {},
      prepareEvidence(evidence),
      AbortSignal.timeout(800),
      () => assert.fail(),
      '/tmp/' + randomUUID() + '.sock',
    ),
  )
  const q = createQueue(async () => ({ unlock: true }))
  const j = q.start('test', prepareEvidence(evidence))
  await new Promise(setImmediate)
  assert.equal(q.read('test', j.job).status, 'unavailable')
})
