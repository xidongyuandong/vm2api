import { promptGuide } from './recovery-prompt.mjs'

const guide = promptGuide()
// Resolve all user-visible and model-visible facts through the same local catalogue.
const labels = new Map(Object.keys(guide.rules).map((kind) => [kind, guide.describe({ kind })]))
const positive = (n) => Number.isSafeInteger(n) && n > 0

export function pointCandidates(report) {
  if (report?.status !== 'compared' || !Array.isArray(report.changes) || !Array.isArray(report.prompts)) return []
  const candidates = new Map()
  for (const { path, hints } of report.prompts) {
    if (!/^messages\[\d{1,8}\]\.content\[\d{1,8}\]$/.test(path) || !Array.isArray(hints)) continue
    const matches = report.changes.filter((change) => change.path === path)
    if (matches.length !== 1 || !['added', 'changed'].includes(matches[0].action)) continue
    const { after } = matches[0]
    if (after?.role !== 'user' || after.type !== 'text' || !positive(after.chars)) continue
    for (const h of hints) {
      const { kind, paragraph, sentence } = h
      if (!labels.has(kind) || !positive(paragraph) || !positive(sentence)) continue
      const key = [path, paragraph, sentence, kind].join('/')
      candidates.set(key, { path, chars: after.chars, code: kind, paragraph, sentence, ...guide.describe(h) })
    }
  }
  return [...candidates.values()]
    .sort((a, b) => Number(b.level === 'conflict') - Number(a.level === 'conflict'))
    .slice(0, 12)
}

function check(ok) {
  if (!ok) throw Error('invalid_refusal_review')
}
const schema = {
  type: 'object',
  additionalProperties: false,
  required: ['selections'],
  properties: {
    selections: { type: 'array', items: { type: 'array', items: { type: 'integer', minimum: 0, maximum: 11 } } },
  },
}

// Build a fresh closed-vocabulary payload. Never serialize the input objects or the server's
// mapping from anonymous row/column numbers to request IDs, paths or sentence coordinates.
export async function analyzePoints(cfg, batches, send = fetch) {
  check(Array.isArray(batches) && batches.length > 0 && batches.length <= 8)
  const input = batches.map((batch) => {
    check(Array.isArray(batch) && batch.length > 0 && batch.length <= 12)
    return batch.map(({ code }, index) => {
      check(labels.has(code))
      return {
        index,
        issue: labels.get(code).title,
        evidence: labels.get(code).reason,
        scope: labels.get(code).level,
        suggestion: labels.get(code).replacement,
      }
    })
  })
  const url = new URL(cfg.endpoint)
  check(
    url.protocol === 'https:' &&
      url.pathname === '/v1/responses' &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      cfg.apiKey &&
      cfg.model
  )
  const response = await send(url, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(45000),
    headers: { authorization: 'Bearer ' + cfg.apiKey, 'content-type': 'application/json' },
    body: JSON.stringify({
      model: cfg.model,
      store: false,
      stream: true,
      max_output_tokens: 2048,
      instructions:
        '逐行独立审阅匿名提问的变化。仅保留有具体依据且建议能解决对应问题的编号。区分明确隐私冲突、待核实授权、产品输出限制和一般建议，不要把提醒升级为政策结论。不要推断上游拒答原因或认定违规。返回 selections 二维数组，和输入行一一对应。每行仅含该行不重复的 index，证据不足为 []，保留空行。',
      input: JSON.stringify(input),
      text: { format: { type: 'json_schema', name: 'refusal_points', strict: true, schema } },
    }),
  })
  if (!response.ok) {
    await response.body?.cancel()
    throw Error('refusal_review_unavailable')
  }
  const decoder = new TextDecoder()
  let raw = ''
  for await (const part of response.body) {
    raw += decoder.decode(part, { stream: true })
    check(raw.length <= 180000)
  }
  let answer = ''
  let complete = false
  for (const line of (raw + decoder.decode()).split('\n')) {
    if (!line.startsWith('data:')) continue
    const data = line.slice(5).trim()
    if (data === '[DONE]') continue
    const event = JSON.parse(data)
    check(
      !complete &&
        ![
          'error',
          'response.failed',
          'response.incomplete',
          'response.refusal.delta',
          'response.refusal.done',
        ].includes(event.type)
    )
    if (event.type === 'response.output_text.delta') {
      check(typeof event.delta === 'string')
      answer += event.delta
    } else if (event.type === 'response.completed') {
      check(!event.response?.status || event.response.status === 'completed')
      complete = true
    }
  }
  check(complete && answer.length <= 4096)
  const value = JSON.parse(answer)
  check(
    value &&
      Object.keys(value).length === 1 &&
      Array.isArray(value.selections) &&
      value.selections.length === input.length
  )
  value.selections.forEach((row, i) => {
    check(Array.isArray(row) && new Set(row).size === row.length)
    check(row.every((index) => Number.isSafeInteger(index) && index >= 0 && index < input[i].length))
  })
  return value.selections
}

// Structural facts stay local. These descriptions contain no source text or model diagnosis.
const allowedSignals=new Set(['链接','代码块','凭据样式','指令覆盖措辞','文件路径','外部命令','运行验证','项目查看','项目修改','管理依赖'])
export const safeSignals=info=>Array.isArray(info?.signals)?[...new Set(info.signals.filter(x=>allowedSignals.has(x)))]:[]
export function describeChanges(report) {
  return (report?.changes || []).map(c => {
    const b = c.after || c.before || {}
    const kind = c.action === 'moved' ? 'moved' : c.action === 'removed' ? 'removed' : b.type === 'tool_result' ? 'tool' : b.type === 'tool_use' ? 'tool_call' : b.role === 'system' ? 'system' : b.role === 'user' && b.type === 'text' ? 'input' : 'context'
    const labels = { tool: '工具回传进入上下文，协议角色不代表用户手写提问', tool_call: '模型请求了工具调用', system: '系统文本或工具定义发生变化', input: '用户文本位置发生变化，仅可核对本人可编辑部分', context: '历史回复或上下文发生变化', moved: '相同摘要移位，不计为新增内容', removed: '可比窗口内原位置内容未再出现' }
    const priorSignals=safeSignals(c.before)
    const newSignals=['added','changed'].includes(c.action)?safeSignals(c.after).filter(x=>!priorSignals.includes(x)):[]
    const actor=({tool:'tool',tool_call:'model',input:'user_text',system:'system',context:'context'})[kind]||'unchanged'
    return {actor,priorSignals,newSignals,editable:kind==='input'&&!!report.prompts?.some(p=>p.path===c.path),pairStatus:'unknown',path: c.path, kind, action: c.action, description: labels[kind], beforeChars:c.before?.chars, afterChars:c.after?.chars }
  })
}
