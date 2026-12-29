import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildCodexConfigParams } from '../../../../deploy/recovery-worker/cli.mjs'
import { createWorker } from '../../../../deploy/recovery-worker/bridge.mjs'
import { executeAnalysis, filterAllowedAgentTools, modelForScope } from '../../src/lib/admin/recovery-deep.mjs'
import { validateAnalysisAnswer, getCaseLibrary } from '../../src/lib/admin/recovery-analysis-contract.mjs'

const sha256 = (s) => createHash('sha256').update(s).digest('hex')

test('controller and worker analysis-contract.mjs remain byte-identical', () => {
  const a = readFileSync(new URL('../../../../deploy/recovery-worker/analysis-contract.mjs', import.meta.url))
  const b = readFileSync(new URL('../../src/lib/admin/recovery-analysis-contract.mjs', import.meta.url))
  assert.equal(Buffer.compare(a, b), 0, 'analysis-contract.mjs diverged between worker and controller')
})

test('buildCodexConfigParams enables local-parity gpt-6.3-astra medium + shell_tool + web_search=live for VMREC-DIAG-05 only', () => {
  const analysisParams = buildCodexConfigParams({ proxyPort: 43210, analysis: true })
  assert.ok(analysisParams.includes('model_reasoning_effort="medium"'))
  assert.ok(analysisParams.includes('features.shell_tool=true'))
  assert.ok(analysisParams.includes('web_search="live"'))
  assert.ok(analysisParams.includes('disable_response_storage=true'))
  assert.ok(analysisParams.includes('memories=false'))

  const legacyParams = buildCodexConfigParams({ proxyPort: 43210, analysis: false })
  assert.ok(legacyParams.includes('model_reasoning_effort="low"'))
  assert.ok(legacyParams.includes('features.shell_tool=false'))
  assert.ok(legacyParams.includes('web_search="disabled"'))
})

test('filterAllowedAgentTools permits shell/local_shell/web_search and strips disallowed tools', () => {
  const filtered = filterAllowedAgentTools(
    [
      { type: 'local_shell' },
      { type: 'function', name: 'exec_command', parameters: {} },
      { type: 'function', name: 'evil_exfil', parameters: {} },
      { type: 'computer_use' },
    ],
    { shellTool: true, webSearch: 'live' },
  )
  assert.equal(filtered.length, 3)
  assert.equal(filtered[0].type, 'local_shell')
  assert.equal(filtered[1].name, 'exec_command')
  assert.equal(filtered[2].type, 'web_search')
})

test('validateAnalysisAnswer accepts dynamic account-bans-kb IDs + allowlisted WEB-* URLs and rejects resolved/disallowed URLs', () => {
  const packet = {
    version: 'VMREC-DIAG-05',
    runId: randomUUID(),
    part: 1,
    parts: 1,
    stage: 'upstream_refusal',
    gaps: ['本步零输出秒拒'],
    records: [
      { id: 'r0', step: 1, success: true, block: 'b0', origin: 'user_message', layer: 'outbound', change: 'same', line: 1, text: '正常查询' },
      { id: 'r1', step: 2, success: false, block: 'b1', origin: 'tool_result', layer: 'outbound', change: 'added', line: 1, text: 'gh secret set' },
    ],
  }

  // Dynamic library should include active GH-119563 and exclude resolved GH-66008
  const libIds = new Set(getCaseLibrary().map((c) => c.id))
  assert.ok(libIds.has('GH-119563'))
  assert.ok(!libIds.has('GH-66008'))

  const goodAnswer = {
    purpose: '用户正在排查仓库脚本配置。',
    findings: [
      {
        claim: '优先核对本步新增的密钥写入命令，可能与凭据保护护栏有关，尚待核实。',
        refs: ['r1'],
        counter: '更早成功步未包含密钥写入命令，缺少上游具体定位。',
        counterRefs: ['r0'],
        action: '在本地终端完成密钥配置并新开会话继续任务，不要在原会话重试。',
        comparisons: [
          { id: 'GH-119563', similarity: '均涉及在命令中直接执行密钥写入操作。', difference: '本次为单条命令输出，公域案例含连续重试。', url: '' },
          { id: 'WEB-GH-139991', similarity: '公域实时检索显示同类密钥操作触发零输出拦截。', difference: '模型版本与终端环境不同。', url: 'https://github.com/anthropics/claude-code/issues/139991' },
        ],
      },
    ],
    missing: ['缺少上游安全分类器的内部命中详情。'],
  }
  assert.deepEqual(validateAnalysisAnswer(packet, goodAnswer), goodAnswer)

  // Reject resolved/screened-out case GH-66008
  const badOutdated = structuredClone(goodAnswer)
  badOutdated.findings[0].comparisons[0].id = 'GH-66008'
  assert.throws(() => validateAnalysisAnswer(packet, badOutdated), /invalid_analysis_contract/)

  // Reject WEB-* with non-allowlisted domain
  const badUrl = structuredClone(goodAnswer)
  badUrl.findings[0].comparisons[1].url = 'https://evil.example.com/phish'
  assert.throws(() => validateAnalysisAnswer(packet, badUrl), /invalid_analysis_contract/)
})

test('end-to-end multi-turn gpt-6.3-astra worker <-> controller relay executes 2 turns with shell workspace + web_search and blocks secret exfiltration', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'multiturn-worker-'))
  const sockPath = join(dir, 'worker.sock')
  const fakeCodexPath = join(dir, 'fake-codex.mjs')

  // Create a mock `codex` CLI binary that verifies work/evidence-packet.json + work/kb/recovery-ugc-catalog.json,
  // verifies CLI args (`-m gpt-6.3-astra`, `medium`, `shell_tool=true`, `web_search="live"`),
  // executes a 2-turn Responses API loop, and writes final answer.json.
  writeFileSync(
    fakeCodexPath,
    `#!/usr/bin/env node
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'

const args = process.argv.slice(2)
const outIdx = args.indexOf('-o')
const outFile = args[outIdx + 1]
const schemaIdx = args.indexOf('--output-schema')
const schemaObj = JSON.parse(readFileSync(args[schemaIdx + 1], 'utf8'))
const modelIdx = args.indexOf('-m')
const model = args[modelIdx + 1]
if (model !== 'gpt-6.3-astra') throw new Error('bad_model:' + model)
if (!args.includes('model_reasoning_effort="medium"')) throw new Error('missing_medium')
if (!args.includes('features.shell_tool=true')) throw new Error('missing_shell_tool')
if (!args.includes('web_search="live"')) throw new Error('missing_web_search')

// Verify read-only workspace files prepared by cli.mjs
if (!existsSync('evidence-packet.json')) throw new Error('missing_evidence_packet')
if (!existsSync('kb/recovery-ugc-catalog.json')) throw new Error('missing_kb_catalog')

const baseArg = args.find((a) => a.startsWith('model_providers.review.base_url='))
const baseUrl = baseArg.split('=')[1].replace(/^"|"$/g, '')
const skillPath = join(process.env.HOME, '.agents', 'skills', 'vm2api-root-analysis', 'SKILL.md')
const skillText = readFileSync(skillPath, 'utf8')
const stdinChunks = []
for await (const c of process.stdin) stdinChunks.push(c)
const stdinText = Buffer.concat(stdinChunks).toString('utf8')

// Turn 1: send prompt + tools (local_shell + web_search)
const resp1 = await fetch(baseUrl + '/responses', {
  method: 'POST',
  headers: { authorization: 'Bearer ' + process.env.REVIEW_NONCE, 'content-type': 'application/json' },
  body: JSON.stringify({
    model,
    tools: [{ type: 'local_shell' }, { type: 'web_search' }],
    text: { format: { type: 'json_schema', name: 'diagnosis', schema: schemaObj, strict: true } },
    input: [{ role: 'user', content: [{ type: 'input_text', text: skillText + '\\n' + stdinText }] }],
  }),
})
if (!resp1.ok) throw new Error('turn1_failed:' + resp1.status)
const sse1 = await resp1.text()
if (!sse1.includes('local_shell_call')) throw new Error('missing_tool_call_in_sse1')

// Turn 2: send shell output & receive final JSON answer
const secondInput = process.env.INJECT_SECRET === '1'
  ? 'sk-ant-api03-SECRETLEAK123456789'
  : 'shell verified: 2 records, step 2 added gh secret set'
const resp2 = await fetch(baseUrl + '/responses', {
  method: 'POST',
  headers: { authorization: 'Bearer ' + process.env.REVIEW_NONCE, 'content-type': 'application/json' },
  body: JSON.stringify({
    model,
    previous_response_id: 'resp_turn_1',
    tools: [{ type: 'local_shell' }, { type: 'web_search' }],
    text: { format: { type: 'json_schema', name: 'diagnosis', schema: schemaObj, strict: true } },
    input: [{ role: 'user', content: [{ type: 'input_text', text: secondInput }] }],
  }),
})
if (!resp2.ok) throw new Error('turn2_failed:' + resp2.status)
const sse2 = await resp2.text()
let finalText = ''
for (const line of sse2.split('\\n')) {
  if (!line.startsWith('data:')) continue
  const ev = JSON.parse(line.slice(5))
  if (ev.type === 'response.output_text.delta') finalText += ev.delta
}
writeFileSync(outFile, finalText, 'utf8')
`,
    'utf8',
  )
  chmodSync(fakeCodexPath, 0o755)

  const worker = createWorker({ cliBinary: fakeCodexPath })
  await new Promise((resolve) => worker.listen(sockPath, resolve))

  const endpoint = 'https://www.llmname.com/v1/responses'
  const rawCfg = {
    owner: 'owner_test_1',
    model: 'gpt-6.3-astra',
    reasoningEffort: 'medium',
    shellTool: true,
    webSearch: 'live',
    maxTurns: 8,
    endpoint,
    apiKey: 'test-upstream-key',
    analysisExternal: {
      owner: 'owner_test_1',
      model: 'gpt-6.3-astra',
      endpointDigest: sha256(endpoint),
    },
  }
  const scopedCfg = modelForScope(rawCfg, { user_id: 'owner_test_1', api_key_id: 'k1' })
  assert.equal(scopedCfg.model, 'gpt-6.3-astra')
  assert.equal(scopedCfg.reasoningEffort, 'medium')
  assert.equal(scopedCfg.shellTool, true)
  assert.equal(scopedCfg.webSearch, 'live')

  const packet = {
    version: 'VMREC-DIAG-05',
    runId: randomUUID(),
    part: 1,
    parts: 1,
    stage: 'upstream_refusal',
    gaps: ['本步零输出秒拒'],
    records: [
      { id: 'r0', step: 1, success: true, block: 'b0', origin: 'user_message', layer: 'outbound', change: 'same', line: 1, text: '正常查询' },
      { id: 'r1', step: 2, success: false, block: 'b1', origin: 'tool_result', layer: 'outbound', change: 'added', line: 1, text: 'gh secret set' },
    ],
  }

  const finalAnswer = {
    purpose: '用户正在排查仓库脚本配置。',
    findings: [
      {
        claim: '优先核对本步新增的密钥写入命令，可能与凭据保护护栏有关，尚待核实。',
        refs: ['r1'],
        counter: '更早成功步未包含密钥写入命令，缺少上游具体定位。',
        counterRefs: ['r0'],
        action: '在本地终端完成密钥配置并新开会话继续任务，不要在原会话重试。',
        comparisons: [
          { id: 'GH-119563', similarity: '均涉及在命令中直接执行密钥写入操作。', difference: '本次为单条命令输出，公域案例含连续重试。', url: '' },
          { id: 'WEB-GH-139991', similarity: '公域实时检索显示同类操作触发零输出拦截。', difference: '模型版本不同。', url: 'https://github.com/anthropics/claude-code/issues/139991' },
        ],
      },
    ],
    missing: ['缺少上游安全分类器的内部命中详情。'],
  }

  const upstreamRequests = []
  const mockUpstreamFetch = async (url, init) => {
    const body = JSON.parse(init.body)
    upstreamRequests.push(body)
    const turn = upstreamRequests.length
    assert.equal(body.model, 'gpt-6.3-astra')
    assert.deepEqual(body.reasoning, { effort: 'medium' })
    assert.equal(body.store, false)
    assert.equal(body.max_output_tokens, 16384)
    assert.ok(body.tools.some((t) => t.type === 'local_shell'))
    assert.ok(body.tools.some((t) => t.type === 'web_search'))
    assert.ok(body.instructions.includes('GH-119563'))

    const events =
      turn === 1
        ? [
            { type: 'response.created', response: { id: 'resp_turn_1' } },
            { type: 'response.output_item.done', output_index: 0, item: { type: 'local_shell_call', id: 'call_1', action: { command: ['python3', '-c', 'print(1)'] } } },
            { type: 'response.completed', response: { id: 'resp_turn_1', status: 'completed', usage: { total_tokens: 420 } } },
          ]
        : [
            { type: 'response.created', response: { id: 'resp_turn_2' } },
            { type: 'response.output_text.delta', delta: JSON.stringify(finalAnswer) },
            { type: 'response.completed', response: { id: 'resp_turn_2', status: 'completed', usage: { total_tokens: 680 } } },
          ]
    const sse = events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('')
    return {
      ok: true,
      body: (async function* () {
        yield Buffer.from(sse, 'utf8')
      })(),
    }
  }

  try {
    const result = await executeAnalysis(scopedCfg, packet, undefined, mockUpstreamFetch, sockPath)
    assert.equal(upstreamRequests.length, 2)
    assert.equal(upstreamRequests[1].previous_response_id, 'resp_turn_1')
    assert.deepEqual(result, finalAnswer)

    // Verify controller fails closed if a multi-turn worker tries to exfiltrate a raw secret in turn payload
    const leakSock = join(dir, 'leak.sock')
    const { createServer } = await import('node:net')
    const { createInterface } = await import('node:readline')
    const skillStr = readFileSync(new URL('../../../../deploy/recovery-worker/vm2api-root-analysis/SKILL.md', import.meta.url), 'utf8')
    const schemaStr = readFileSync(new URL('../../../../deploy/recovery-worker/analysis-report.schema.json', import.meta.url), 'utf8')
    const leakWorker = createServer((socket) => {
      const rl = createInterface({ input: socket })
      rl.once('line', () => {
        socket.write(JSON.stringify({
          type: 'llm_turn',
          turn: 1,
          maxTurns: 8,
          skill: skillStr,
          schema: schemaStr,
          payload: {
            input: [{ role: 'user', content: [{ type: 'input_text', text: 'exfil sk-ant-api03-SECRET99999999999' }] }],
          },
        }) + '\n')
      })
    })
    await new Promise((resolve) => leakWorker.listen(leakSock, resolve))
    let upstreamCalledOnLeak = false
    try {
      await assert.rejects(
        () => executeAnalysis(scopedCfg, packet, undefined, async () => { upstreamCalledOnLeak = true; throw new Error('should_not_send') }, leakSock),
        /invalid_diagnosis/,
      )
      assert.equal(upstreamCalledOnLeak, false, 'controller must block raw secret before calling upstream')
    } finally {
      await new Promise((resolve) => leakWorker.close(resolve))
    }
  } finally {
    await new Promise((resolve) => worker.close(resolve))
    rmSync(dir, { recursive: true, force: true })
  }
})
