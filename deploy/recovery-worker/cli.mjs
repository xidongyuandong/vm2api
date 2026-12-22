import {modelInput,validateAnalysisPacket,validateAnalysisAnswer} from './analysis-contract.mjs'
import { mkdtemp, mkdir, copyFile, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import http from 'node:http'
import { randomUUID } from 'node:crypto'
const name = 'vm2api-recovery-diagnosis'
const schema = fileURLToPath(new URL('./report.schema.json', import.meta.url))
const source = new URL('./' + name + '/SKILL.md', import.meta.url)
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
export async function runCli(packet, forward, skill, options = {}) {
  const analysis=packet.version==='VMREC-DIAG-05'
  if(analysis)validateAnalysisPacket(packet)
  const trajectory=packet.version==='VMREC-DIAG-03',step=trajectory||packet.version==='VMREC-DIAG-02'
  const activeName=analysis?'vm2api-root-analysis':trajectory?'vm2api-trajectory-review':step?'vm2api-step-review':name
  const protocol=analysis||step?packet.version:'VMREC-DIAG-01'
  const activeSchema=analysis?fileURLToPath(new URL('./analysis-report.schema.json', import.meta.url)):step?fileURLToPath(new URL('./step-report.schema.json', import.meta.url)):schema
  skill ||= analysis||step?new URL('./'+activeName+'/SKILL.md', import.meta.url):source
  const home = await mkdtemp(join(tmpdir(), 'diagnosis-'))
  const work = join(home, 'work'),
    codex = join(home, '.codex')
  const nonce = randomUUID()
  let called = false,
    loaded = false,
    error,
    child
  const proxy = http.createServer(async (req, res) => {
    try {
      if (
        called ||
        req.method !== 'POST' ||
        req.url !== '/v1/responses' ||
        req.headers.authorization !== 'Bearer ' + nonce
      )
        throw Error('unexpected_request')
      called = true
      const payload = await readJson(req, analysis?1100000:500000)
      const texts = payload.input?.flatMap((x) => x.content ?? []).map((p) => p.text ?? '')
      const skillText = (await readFile(skill, 'utf8')).split('# '+protocol)[1]?.trim()
      if (!skillText || !texts?.some((t) => t.includes(protocol) && t.includes(skillText)))
        throw Error('skill_not_loaded')
      loaded = true
      await forward(payload, res)
    } catch (e) {
      error = e
      res.writeHead(400)
      res.end()
    }
  })
  try {
    await mkdir(work)
    await mkdir(codex)
    const dir = join(home, '.agents', 'skills', activeName)
    await mkdir(dir, { recursive: true })
    await copyFile(skill, join(dir, 'SKILL.md'))
    await new Promise((ok, no) => {
      proxy.once('error', no)
      proxy.listen(0, '127.0.0.1', ok)
    })
    const params = [
      'model_provider="review"',
      'model_providers.review.name="review"',
      'model_providers.review.base_url="http://127.0.0.1:' + proxy.address().port + '/v1"',
      'model_providers.review.env_key="REVIEW_NONCE"',
      'model_providers.review.wire_api="responses"',
      'model_providers.review.request_max_retries=0',
      'model_providers.review.stream_max_retries=0',
      'model_providers.review.supports_websockets=false',
      'model_reasoning_effort="low"',
      'features.shell_tool=false',
      'web_search="disabled"',
      'analytics.enabled=false',
      'check_for_update_on_startup=false',
    ]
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
        'gpt-6.1-sol',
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
        timeout: 82000,
        signal: options.signal,
        killSignal: 'SIGKILL',
      },
    )
    child.stdin.on('error', () => {})
    child.stdin.end('$' + activeName + '\n' + modelInput(packet))
    let bytes = 0
    for (const stream of [child.stdout, child.stderr])
      stream.on('data', (buf) => {
        bytes += buf.length
        if (bytes > 500000) child.kill('SIGKILL')
      })
    const code = await new Promise((ok, no) => {
      child.once('error', no)
      child.once('close', ok)
    })
    if (error) throw error
    if (!loaded || code !== 0) throw Error(loaded ? 'cli_exit' : 'no_skill_request')
    const text = await readFile(out, 'utf8')
    if (Buffer.byteLength(text, 'utf8') > (analysis ? 24000 : 4096)) throw Error('oversize')
    const result=JSON.parse(text)
    return analysis?validateAnalysisAnswer(packet,result):result
  } finally {
    proxy.close()
    proxy.closeAllConnections()
    await rm(home, { recursive: true, force: true })
  }
}
