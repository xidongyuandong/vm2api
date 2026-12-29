import {
  modelInput,
  validateAnalysisPacket,
  validateAnalysisAnswer,
  defaultAnalysisModel,
  defaultReasoningEffort,
  maxAnalysisTurns,
} from './analysis-contract.mjs'
import { mkdtemp, mkdir, copyFile, readFile, writeFile, rm, access, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import http from 'node:http'
import { randomUUID } from 'node:crypto'

const name = 'vm2api-recovery-diagnosis'
const schema = fileURLToPath(new URL('./report.schema.json', import.meta.url))
const source = new URL('./' + name + '/SKILL.md', import.meta.url)
const bundledCatalog = fileURLToPath(new URL('./recovery-ugc-catalog.json', import.meta.url))

export async function readJson(req, limit) {
  const data = []
  let n = 0
  for await (const chunk of req) {
    n += chunk.length
    if (n > limit) throw Error('oversize')
    data.push(chunk)
  }
  return JSON.parse(Buffer.concat(data).toString())
}

async function mountReadOnlyKb(workDir) {
  const kbLink = join(workDir, 'kb')
  const liveKbDir = process.env.RECOVERY_KB_DIR || '/opt/vm2api/data/recovery-kb/current'
  try {
    await access(join(liveKbDir, 'recovery-ugc-catalog.json'))
    await symlink(liveKbDir, kbLink)
    return
  } catch {}
  await mkdir(kbLink, { recursive: true })
  try {
    await copyFile(bundledCatalog, join(kbLink, 'recovery-ugc-catalog.json'))
  } catch {}
}

export function buildCodexConfigParams({ proxyPort, analysis, options = {} }) {
  const reasoningEffort = analysis
    ? String(options.reasoningEffort || process.env.RECOVERY_ANALYSIS_REASONING_EFFORT || defaultReasoningEffort)
    : 'low'
  const shellTool = analysis
    ? options.shellTool !== false && process.env.RECOVERY_ANALYSIS_SHELL_TOOL !== 'false'
    : false
  const webSearch = analysis
    ? String(options.webSearch || process.env.RECOVERY_ANALYSIS_WEB_SEARCH || 'live')
    : 'disabled'

  return [
    'model_provider="review"',
    'model_providers.review.name="review"',
    'model_providers.review.base_url="http://127.0.0.1:' + proxyPort + '/v1"',
    'model_providers.review.env_key="REVIEW_NONCE"',
    'model_providers.review.wire_api="responses"',
    'model_providers.review.request_max_retries=0',
    'model_providers.review.stream_max_retries=0',
    'model_providers.review.supports_websockets=false',
    `model_reasoning_effort="${reasoningEffort}"`,
    `features.shell_tool=${shellTool ? 'true' : 'false'}`,
    `web_search="${webSearch}"`,
    'disable_response_storage=true',
    'memories=false',
    'analytics.enabled=false',
    'check_for_update_on_startup=false',
  ]
}

export async function runCli(packet, forward, skill, options = {}) {
  const analysis = packet.version === 'VMREC-DIAG-05'
  if (analysis) validateAnalysisPacket(packet)
  const trajectory = packet.version === 'VMREC-DIAG-03'
  const step = trajectory || packet.version === 'VMREC-DIAG-02'
  const activeName = analysis
    ? 'vm2api-root-analysis'
    : trajectory
      ? 'vm2api-trajectory-review'
      : step
        ? 'vm2api-step-review'
        : name
  const protocol = analysis || step ? packet.version : 'VMREC-DIAG-01'
  const activeSchema = analysis
    ? fileURLToPath(new URL('./analysis-report.schema.json', import.meta.url))
    : step
      ? fileURLToPath(new URL('./step-report.schema.json', import.meta.url))
      : schema
  skill ||= analysis || step ? new URL('./' + activeName + '/SKILL.md', import.meta.url) : source

  const maxTurns = analysis ? Math.min(12, Math.max(1, Number(options.maxTurns || maxAnalysisTurns))) : 1
  const model = analysis
    ? String(options.model || process.env.RECOVERY_ANALYSIS_MODEL || defaultAnalysisModel)
    : 'gpt-6.1-sol'
  const timeoutMs = analysis ? Number(options.timeoutMs || 180000) : 82000

  const home = await mkdtemp(join(tmpdir(), 'diagnosis-'))
  const work = join(home, 'work')
  const codex = join(home, '.codex')
  const nonce = randomUUID()
  let turns = 0
  let loaded = false
  let error
  let child

  const proxy = http.createServer(async (req, res) => {
    try {
      if (
        turns >= maxTurns ||
        req.method !== 'POST' ||
        req.url !== '/v1/responses' ||
        req.headers.authorization !== 'Bearer ' + nonce
      )
        throw Error('unexpected_request')
      turns += 1
      const payload = await readJson(req, analysis ? 2200000 : 500000)
      if (turns === 1) {
        const texts = payload.input?.flatMap((x) => x.content ?? []).map((p) => p.text ?? '')
        const skillText = (await readFile(skill, 'utf8')).split('# ' + protocol)[1]?.trim()
        if (!skillText || !texts?.some((t) => t.includes(protocol) && t.includes(skillText)))
          throw Error('skill_not_loaded')
        loaded = true
      }
      await forward(payload, res, { turn: turns, maxTurns })
    } catch (e) {
      error = e
      if (!res.headersSent) res.writeHead(400)
      res.end()
    }
  })

  try {
    await mkdir(work)
    await mkdir(codex)
    const dir = join(home, '.agents', 'skills', activeName)
    await mkdir(dir, { recursive: true })
    await copyFile(skill, join(dir, 'SKILL.md'))

    if (analysis) {
      // Pre-populate read-only workspace with pre-redacted evidence packet and live-synced account-bans-kb.
      await writeFile(join(work, 'evidence-packet.json'), modelInput(packet), 'utf8')
      await mountReadOnlyKb(work)
    }

    await new Promise((ok, no) => {
      proxy.once('error', no)
      proxy.listen(0, '127.0.0.1', ok)
    })

    const params = buildCodexConfigParams({
      proxyPort: proxy.address().port,
      analysis,
      options,
    })
    const out = join(home, 'answer.json')
    child = spawn(
      options.binary || 'codex',
      [
        'exec',
        '--ignore-user-config',
        '--ignore-rules',
        '--skip-git-repo-check',
        '--ephemeral',
        '--sandbox',
        'read-only',
        '--json',
        '--output-schema',
        activeSchema,
        '-o',
        out,
        '-m',
        model,
        ...params.flatMap((p) => ['-c', p]),
        '-',
      ],
      {
        cwd: work,
        env: {
          HOME: home,
          CODEX_HOME: codex,
          REVIEW_NONCE: nonce,
          PATH: '/usr/local/bin:/usr/bin:/bin',
          LANG: 'C.UTF-8',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: timeoutMs,
        signal: options.signal,
        killSignal: 'SIGKILL',
      },
    )
    child.stdin.on('error', () => {})
    child.stdin.end('$' + activeName + '\n' + modelInput(packet))
    let bytes = 0
    const stdoutLimit = analysis ? 2000000 : 500000
    for (const stream of [child.stdout, child.stderr])
      stream.on('data', (buf) => {
        bytes += buf.length
        if (bytes > stdoutLimit) child.kill('SIGKILL')
      })
    const code = await new Promise((ok, no) => {
      child.once('error', no)
      child.once('close', ok)
    })
    if (error) throw error
    if (!loaded || code !== 0) throw Error(loaded ? 'cli_exit' : 'no_skill_request')
    const text = await readFile(out, 'utf8')
    if (Buffer.byteLength(text, 'utf8') > (analysis ? 24000 : 4096)) throw Error('oversize')
    const result = JSON.parse(text)
    return analysis ? validateAnalysisAnswer(packet, result) : result
  } finally {
    proxy.close()
    proxy.closeAllConnections()
    await rm(home, { recursive: true, force: true })
  }
}
