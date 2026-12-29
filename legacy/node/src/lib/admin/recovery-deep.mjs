import {
  modelInput,
  reviewModelAnswer,
  getCaseInstructions,
  validateAnalysisPacket,
  validateAnalysisAnswer,
  defaultAnalysisModel,
  defaultReasoningEffort,
  maxAnalysisTurns,
} from './recovery-analysis-contract.mjs'
import {validateTrajectoryPacket,validateTrajectoryAnswer} from './recovery-trajectory-contract.mjs'
import { createHash, randomUUID } from 'node:crypto'
import { connect } from 'node:net'
import { createInterface } from 'node:readline'
const version = 'VMREC-DIAG-01'
const digest = (s) => createHash('sha256').update(s).digest('hex')
const tags = ['链接', '代码块', '凭据样式', '指令覆盖措辞', '文件路径', '外部命令']
const types = [
  'text',
  'tool_use',
  'tool_result',
  'image',
  'document',
  'thinking',
  'redacted_thinking',
  'tool_definition',
  'other',
]
const pathPattern = /^(?:messages\[\d{1,8}\]\.content|system|tools)\[\d{1,8}\]$/
function requireValid(check) {
  if (!check) throw Error('invalid_diagnosis')
}
function fields(data, names) {
  requireValid(data && typeof data === 'object' && Object.keys(data).sort().join(',') === names)
}
function count(n) {
  requireValid(Number.isSafeInteger(n) && n >= 0)
  return n
}
function block(b) {
  if (!b) return undefined
  requireValid(['system', 'assistant', 'user'].includes(b.role) && types.includes(b.type) && Array.isArray(b.signals))
  return { role: b.role, type: b.type, chars: count(b.chars), signals: tags.filter((t) => b.signals.includes(t)) }
}
function change(c) {
  requireValid(
    typeof c.path === 'string' &&
      pathPattern.test(c.path) &&
      ['moved', 'added', 'changed', 'removed'].includes(c.action),
  )
  const before = block(c.before),
    after = block(c.after)
  requireValid(Boolean(before) === (c.action !== 'added') && Boolean(after) === (c.action !== 'removed'))
  const kind =
    c.action === 'moved'
      ? 'moved'
      : !after
        ? 'removed'
        : after.type === 'tool_result'
          ? 'tool'
          : after.role === 'user'
            ? 'input'
            : after.role === 'system'
              ? 'system'
              : 'context'
  return { path: c.path, action: c.action, before, after, kind }
}
export function prepareEvidence(r) {
  if (
    r.status !== 'compared' ||
    !['worker', 'inbound', 'outbound'].includes(r.source) ||
    !r.changes?.length ||
    r.changes.length > 24
  )
    return null
  try {
    const current = count(r.current.step),
      previous = count(r.previous.step)
    if (!previous || current !== previous + 1) return null
    const changes=r.changes.filter(c=>Array.isArray(r.prompts)&&r.prompts.some(p=>p.path===c.path)&&c.after?.role==='user'&&c.after.type==='text'&&['added','changed'].includes(c.action))
    if(!changes.length)return null
    const control = r.comparison ?? {}
    const flag = (v) => (typeof v === 'boolean' ? v : null)
    return {
      source: r.source,
      current,
      previous,
      omitted: count(r.omitted ?? 0)+r.changes.length-changes.length,
      comparison: {
        sameModel: flag(control.sameModel),
        sameAccount: flag(control.sameAccount),
        previousVerified: flag(control.previousVerified),
        positiveMatches: count(control.positiveMatches ?? 0),
      },
      changes: changes.map(change),
    }
  } catch {
    return null
  }
}
const advice = {
  source: '回到触发时间前的最后一条提问，使用本地检查核对可编辑的原句。',
  compare: '只核对这次增加或改写的要求。若与输入框中的内容不符，请忽略该项。',
  support: '请向管理员提供请求时间和面板中的设备简称，申请人工复核。',
}
const reason = {
  input: '请只核对输入框中自己写的部分，自动拼接的文字无需修改。',
  tool: '工具结果进入上下文，请核对返回数据的来源和范围。',
  system: '系统上下文或工具定义发生变化，需核对调用配置。',
  context: '历史回复或工具调用有变动，请对照上下文顺序。',
  moved: '相同内容出现在另一个位置，不能当作新增信息。',
  removed: '此前的块在对应位置未出现，可能涉及历史裁剪。',
}
export function validateReport(packet, result) {
  fields(result, 'advice,findings')
  requireValid(
    typeof result.advice === 'string' &&
      Object.hasOwn(advice, result.advice) &&
      Array.isArray(result.findings) &&
      result.findings.length >= 1 &&
      result.findings.length <= 3,
  )
  const seen = new Set()
  const c = packet.comparison
  const paired = c.sameAccount && c.sameModel && c.previousVerified
  const counters = {
    baseline: !paired && '未核实同账号、同模型的成功基线，不能把变化归为拒答原因。',
    overlap:
      paired &&
      c.positiveMatches > 0 &&
      '上一步成功请求也包含 ' + c.positiveMatches + ' 个相同块，不能单凭上下文存在作判断。',
    position: '位置变化可能来自重排，不代表语义变化。',
    context: packet.source !== 'outbound' && '执行器可能继续改写请求，当前证据不能证明实收内容。',
    uncertain: '结构和长度只提供排查线索，不能证明触发了拒答。',
  }
  const findings = result.findings.map((f) => {
    fields(f, 'counter,index,kind')
    const row = packet.changes[f.index]
    requireValid(Number.isInteger(f.index) && row && row.kind === f.kind && !seen.has(f.index))
    requireValid(
      typeof f.counter === 'string' &&
        Object.hasOwn(counters, f.counter) &&
        counters[f.counter] &&
        (f.counter !== 'position' || row.kind === 'moved'),
    )
    seen.add(f.index)
    return { path: row.path, reason: reason[row.kind], counter: counters[f.counter] }
  })
  return {
    version,
    source: packet.source,
    findings,
    advice: advice[result.advice],
    limit:
      (paired ? '' : '无法核实同账号、同模型的成功对照。') +
      (packet.source === 'outbound'
        ? '发送端报告不能证明上游判定原因。'
        : packet.source === 'worker'
          ? '仅有执行器可比消息，无法核实最终出站内容。'
          : '仅有入站档案，无法核实最终出站内容。') +
      (packet.omitted ? '另有 ' + packet.omitted + ' 项变化未参与复核。' : ''),
  }
}

// Single-controller pilot: keep job results briefly in memory, never persist evidence or replay paid jobs on restart.
export function createQueue(execute, clock = Date.now) {
  const jobs = new Map()
  let busy = false,
    next = 0
  function cleanup() {
    for (const [key, j] of jobs) if (j.expiry <= clock()) jobs.delete(key)
  }
  const view = (j) => ({ status: j.status, job: j.job, report: j.report })
  const unavailable = { status: 'unavailable' }
  const timer = setInterval(cleanup, 60000)
  timer.unref()
  return {
    read(scope, job) {
      cleanup()
      const j = jobs.get(scope)
      return j && j.job === job ? view(j) : unavailable
    },
    start(scope, packet) {
      cleanup()
      if (!packet) return { status: 'insufficient' }
      const key = digest(JSON.stringify([version, packet]))
      const old = jobs.get(scope)
      if (old?.key === key) return view(old)
      if (busy || clock() < next || jobs.size >= 24) return unavailable
      const j = { key, job: randomUUID(), status: 'queued', expiry: clock() + 900000 }
      jobs.set(scope, j)
      busy = true
      next = clock() + 30000
      const start = clock()
      setImmediate(async () => {
        j.status = 'running'
        const signal = AbortSignal.timeout(90000)
        try {
          const result = await execute(packet, signal)
          signal.throwIfAborted()
          j.report = validateReport(packet, result)
          j.status = 'done'
        } catch {
          j.status = 'unavailable'
          j.expiry = clock() + 60000
        } finally {
          busy = false
          console.info('[recovery-deep]', version, j.status, packet.source, clock() - start, 'ms')
        }
      })
      return view(j)
    },
  }
}
// Pin the reviewed Skill and output schema. Reject changes before sending any data.
const analysisSkillHash = '70194d8f17bc66c5a2f8631d1ee46b4dafb3fadff24c7497c0655ad6f52d2aee'
const analysisSchemaHash = 'c76d01e2dbff83a45b62d6c6ee82edee21ae249f6880b68da67c17a56a867d46'
const skillHash = 'bacd016009a290626d803fe030477db07daf9714a951b6862f6f0d1d8df6701f'
const schemaHash = 'c2adb8610fd3885a675f6ba990c426cc148dab536d6041833160f65f5c05709a'
const trajectorySkillHash = 'bc33d18fa4d7f8477796462ce2b11ab40568778fcbec63c916d7adb0e1dacec6'
const stepSkillHash = '31fe5079bdf8b9dc0a39d2e910b05e8f51492fe018de953d253640dfcf68ca5f'
const stepSchemaHash = 'b7504bb08c1b3eaa66cdc1b399c8a8ad961bf80c20933c216761b4a1f60c9056'
export function validateStepAgentPacket(packet) {
  fields(packet,'comparable,items,source,version')
  requireValid(packet.version==='VMREC-DIAG-02'&&typeof packet.comparable==='boolean'&&['worker','outbound','inbound','unknown'].includes(packet.source)&&Array.isArray(packet.items)&&packet.items.length<=12)
  for(const item of packet.items){
    fields(item,'comparison,control,kind,layer,materialType,origin,priorReference,ruleIds,valuesPresent')
    requireValid(['identical_block','tag_only','none_found','unavailable'].includes(item.control)&&typeof item.priorReference==='boolean'&&['executor','final_sent','inbound'].includes(item.layer))
    requireValid(['scope','content','source','unknown'].includes(item.kind)&&['directory_listing','assessment_values','field_names','aggregate_statistics','restriction_notice','unknown'].includes(item.materialType)&&['tool_result','user_message','assistant_tool_call','system_instruction','quoted_context','other_context','user_input'].includes(item.origin)&&['exact_line','full_name','parent_only','not_found','unavailable'].includes(item.comparison)&&(item.valuesPresent===null||typeof item.valuesPresent==='boolean')&&Array.isArray(item.ruleIds)&&item.ruleIds.length<=6&&new Set(item.ruleIds).size===item.ruleIds.length&&item.ruleIds.every(id=>/^VM-CONTENT-0[1-6]$/.test(id)))
  }
  return packet
}
export function validateStepAgentReport(packet,result){
  validateStepAgentPacket(packet);fields(result,'findings,missing')
  requireValid(Array.isArray(result.findings)&&result.findings.length<=3&&['none','provider','material','goal','comparison'].includes(result.missing)&&(result.findings.length>0||result.missing!=='none'))
  const seen=new Set()
  for(const finding of result.findings){fields(finding,'index,reason');requireValid(Number.isInteger(finding.index)&&finding.index>=0&&finding.index<packet.items.length&&packet.items[finding.index].kind===finding.reason&&!seen.has(finding.index));seen.add(finding.index)}
  return result
}
const OUTBOUND_SECRET_RE = /(?:\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bkin-panel-[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i

export function filterAllowedAgentTools(rawTools, cfg = {}) {
  const allowShell = cfg.shellTool !== false
  const allowWebSearch = cfg.webSearch !== 'disabled'
  const out = []
  let hasWebSearch = false
  for (const tool of Array.isArray(rawTools) ? rawTools : []) {
    if (!tool || typeof tool !== 'object') continue
    const t = String(tool.type || '')
    if (allowShell && (t === 'shell' || t === 'local_shell')) {
      out.push(tool)
      continue
    }
    if (allowShell && t === 'function' && ['shell', 'local_shell', 'exec_command'].includes(String(tool.name || ''))) {
      out.push(tool)
      continue
    }
    if (allowWebSearch && (t === 'web_search' || t === 'web_search_preview')) {
      hasWebSearch = true
      out.push(tool)
    }
  }
  if (allowWebSearch && !hasWebSearch) {
    out.push({ type: 'web_search' })
  }
  return out
}

async function relayAnalysisTurn(cfg, packet, turnMsg, signal, send) {
  requireValid(
    digest(turnMsg.skill) === analysisSkillHash &&
      digest(turnMsg.schema) === analysisSchemaHash &&
      Number.isInteger(turnMsg.turn) &&
      turnMsg.turn >= 1 &&
      turnMsg.turn <= Math.min(12, Math.max(1, Number(cfg.maxTurns || maxAnalysisTurns))),
  )
  const url = new URL(cfg.endpoint)
  requireValid(
    isAnalysisConfig(cfg, url) &&
      !url.username &&
      !url.password &&
      url.pathname === '/v1/responses' &&
      !url.search &&
      cfg.apiKey &&
      (cfg.model || defaultAnalysisModel),
  )
  const payload = turnMsg.payload && typeof turnMsg.payload === 'object' ? turnMsg.payload : {}
  const inputPayload = payload.input !== undefined ? payload.input : modelInput(packet)
  // Anti-exfiltration guard: never send raw unredacted credentials upstream across multi-turn shell outputs.
  requireValid(!OUTBOUND_SECRET_RE.test(JSON.stringify(inputPayload)))

  const tools = filterAllowedAgentTools(payload.tools, cfg)
  const reasoningEffort = String(cfg.reasoningEffort || defaultReasoningEffort)
  const reqBody = {
    model: cfg.model || defaultAnalysisModel,
    store: false,
    stream: true,
    max_output_tokens: 16384,
    reasoning: { effort: reasoningEffort },
    instructions: turnMsg.skill + getCaseInstructions(),
    input: inputPayload,
    text: { format: { type: 'json_schema', name: 'diagnosis', schema: JSON.parse(turnMsg.schema), strict: true } },
    ...(tools.length ? { tools } : {}),
    ...(typeof payload.previous_response_id === 'string' && payload.previous_response_id
      ? { previous_response_id: payload.previous_response_id }
      : {}),
  }

  const response = await send(url, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers: { authorization: 'Bearer ' + cfg.apiKey, 'content-type': 'application/json' },
    body: JSON.stringify(reqBody),
  })
  if (!response.ok) {
    await response.body?.cancel()
    throw Error('model_failed')
  }
  let raw = ''
  let complete = false
  const decoder = new TextDecoder()
  for await (const chunk of response.body) {
    raw += decoder.decode(chunk, { stream: true })
    requireValid(raw.length < 4000000)
  }
  raw += decoder.decode()
  for (const line of raw.split('\n')) {
    if (!line.startsWith('data:') || line.includes('[DONE]')) continue
    const event = JSON.parse(line.slice(5))
    if (event.type === 'response.completed') {
      complete = true
      const usage = event.response?.usage
      if (Number.isSafeInteger(usage?.total_tokens)) {
        console.info('[recovery-deep]', 'VMREC-DIAG-05', 'turn', turnMsg.turn, 'tokens', usage.total_tokens)
      }
    }
    requireValid(!['response.failed', 'response.incomplete', 'error'].includes(event.type))
  }
  requireValid(complete)
  return { type: 'sse_raw', sse: raw }
}

async function infer(cfg, packet, files, signal, send, protocol=version) {
  const analysis=protocol==='VMREC-DIAG-05'
  const trajectory=protocol==='VMREC-DIAG-03',step=trajectory||protocol==='VMREC-DIAG-02'
  requireValid(digest(files.skill) === (analysis?analysisSkillHash:trajectory?trajectorySkillHash:step?stepSkillHash:skillHash) && digest(files.schema) === (analysis?analysisSchemaHash:step?stepSchemaHash:schemaHash))
  const url = new URL(cfg.endpoint)
  requireValid(
    (analysis ? isAnalysisConfig(cfg, url) : url.protocol === 'https:') &&
      !url.username &&
      !url.password &&
      url.pathname === '/v1/responses' &&
      !url.search &&
      cfg.apiKey &&
      cfg.model,
  )
  const response = await send(url, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers: { authorization: 'Bearer ' + cfg.apiKey, 'content-type': 'application/json' },
    body: JSON.stringify({
      model: cfg.model,
      store: false,
      stream: true,
      max_output_tokens: analysis ? 16384 : 2048,
      ...(analysis ? { reasoning: { effort: String(cfg.reasoningEffort || defaultReasoningEffort) } } : {}),
      instructions: analysis ? files.skill + getCaseInstructions() : files.skill,
      input: analysis ? modelInput(packet) : JSON.stringify(packet),
      text: { format: { type: 'json_schema', name: 'diagnosis', schema: JSON.parse(files.schema), strict: true } },
    }),
  })
  if (!response.ok) {
    await response.body?.cancel()
    throw Error('model_failed')
  }
  let raw = '',
    complete = false,
    answer = ''
  const decoder = new TextDecoder()
  for await (const chunk of response.body) {
    raw += decoder.decode(chunk, { stream: true })
    // SSE framing and lifecycle events can exceed the size of the bounded final JSON.
    requireValid(raw.length < (analysis && packet.compact ? 2000000 : 180000))
  }
  for (const line of (raw + decoder.decode()).split('\n')) {
    if (!line.startsWith('data:') || line.includes('[DONE]')) continue
    const event = JSON.parse(line.slice(5))
    if (event.type === 'response.output_text.delta') {
      requireValid(typeof event.delta==='string')
      answer += event.delta
      requireValid(answer.length <= (analysis ? 24000 : 4096))
    }
    if (event.type === 'response.completed') {
      complete = true
      const usage = event.response?.usage
      if (Number.isSafeInteger(usage?.total_tokens))
        console.info('[recovery-deep]', protocol, 'tokens', usage.total_tokens)
    }
    requireValid(!['response.failed', 'response.incomplete', 'error'].includes(event.type))
  }
  requireValid(complete && Buffer.byteLength(answer, 'utf8') <= (analysis ? 24000 : 4096))
  const value = JSON.parse(answer)
  if(analysis){
    try{
      const reviewed=reviewModelAnswer(packet,value)
      if(reviewed!==value)console.info('[recovery-deep]',protocol,'same_step_excluded',value.findings.length-reviewed.findings.length)
      return reviewed
    }catch(error){
      console.warn('[recovery-deep]',protocol,'report_validation_failed')
      throw error
    }
  }
  else if(trajectory)validateTrajectoryAnswer(packet,value)
  else if(step)validateStepAgentReport(packet,value)
  else validateReport(packet, value)
  return value
}
export async function executeDeep(cfg, packet, signal, send = fetch, socketPath = '/run/recovery-bus/worker.sock') {
  const socket = connect({ path: socketPath, signal })
  socket.on('error', () => socket.destroy())
  let bytes = 0
  socket.on('data', (b) => {
    bytes += b.length
    if (bytes > 24000) socket.destroy()
  })
  const reader = createInterface({ input: socket })
  socket.once('close', () => reader.close())
  const lines = reader[Symbol.asyncIterator]()
  try {
    socket.write(JSON.stringify(packet) + '\n')
    const files = JSON.parse((await lines.next()).value)
    const result = await infer(cfg, packet, files, signal, send)
    socket.write(JSON.stringify(result) + '\n')
    const actual = JSON.parse((await lines.next()).value)
    requireValid(JSON.stringify(actual) === JSON.stringify(result))
    return actual
  } finally {
    reader.close()
    socket.destroy()
  }
}

// VMREC-DIAG-02 accepts only reviewed enums. Never attach free notes or original content.
export async function executeStepAgent(cfg, packet, signal, send = fetch, socketPath = '/run/recovery-bus/worker.sock') {
  validateStepAgentPacket(packet)
  return executeReview(cfg,packet,signal,send,socketPath,validateStepAgentReport)
}
export async function executeTrajectoryAgent(cfg,packet,signal,send=fetch,socketPath='/run/recovery-bus/worker.sock'){
  validateTrajectoryPacket(packet)
  return executeReview(cfg,packet,signal,send,socketPath,validateTrajectoryAnswer)
}
async function executeReview(cfg,packet,signal,send,socketPath,validate){
  const isAnalysis = packet.version === 'VMREC-DIAG-05'
  const limit = isAnalysis ? 195000 : packet.compact===true?76000:15000
  signal=signal?AbortSignal.any([signal,AbortSignal.timeout(limit)]):AbortSignal.timeout(limit)
  signal.throwIfAborted()
  const socket = connect({path:socketPath,signal})
  socket.on('error',()=>socket.destroy())
  let bytes=0
  const maxSocketBytes = isAnalysis ? 8000000 : 24000
  socket.on('data',chunk=>{bytes+=chunk.length;if(bytes>maxSocketBytes)socket.destroy()})
  const reader=createInterface({input:socket})
  socket.once('close',()=>reader.close())
  const lines=reader[Symbol.asyncIterator]()
  try {
    socket.write(JSON.stringify(packet)+'\n')
    const first=await lines.next()
    requireValid(!first.done)
    const msg=JSON.parse(first.value)
    if (isAnalysis && msg && msg.type === 'llm_turn') {
      // Bounded multi-turn agentic loop for VMREC-DIAG-05 (gpt-6.3-astra + medium + shell + web_search).
      let current = msg
      let turns = 0
      const turnCap = Math.min(12, Math.max(1, Number(cfg.maxTurns || maxAnalysisTurns)))
      while (current && current.type === 'llm_turn') {
        turns += 1
        requireValid(turns <= turnCap)
        const reply = await relayAnalysisTurn(cfg, packet, current, signal, send)
        signal.throwIfAborted()
        socket.write(JSON.stringify(reply) + '\n')
        const next = await lines.next()
        requireValid(!next.done)
        current = JSON.parse(next.value)
      }
      const actual = current && current.type === 'final' ? current.result : current
      const reviewed = reviewModelAnswer(packet, actual)
      return validate(packet, reviewed)
    }
    const result=await infer(cfg,packet,msg,signal,send,packet.version)
    signal.throwIfAborted()
    socket.write(JSON.stringify(result)+'\n')
    const last=await lines.next()
    requireValid(!last.done)
    const parsedLast=JSON.parse(last.value)
    const actual=isAnalysis && parsedLast && parsedLast.type === 'final' ? parsedLast.result : parsedLast
    requireValid(JSON.stringify(actual)===JSON.stringify(result))
    return validate(packet,actual)
  } finally {
    reader.close();socket.destroy()
  }
}

// The external destination is pinned in the service configuration. Never accept a client URL.
const authorized=Symbol('approved model')
export function modelForScope(cfg,row){
 const ext=cfg.analysisExternal
 if(!ext||!row||row.user_id!==cfg.owner||ext.owner!==cfg.owner||
    !row.api_key_id||(ext.keyId!=null&&row.api_key_id!==ext.keyId)||ext.model!==cfg.model||
    !cfg.endpoint||ext.endpointDigest!==digest(cfg.endpoint))return cfg.analysisLocal
 const {endpoint,model,apiKey}=cfg
 return {
   [authorized]:ext.endpointDigest,
   external:true,
   endpoint,
   model: model || defaultAnalysisModel,
   apiKey,
   reasoningEffort: String(cfg.reasoningEffort || ext.reasoningEffort || defaultReasoningEffort),
   shellTool: cfg.shellTool !== false && ext.shellTool !== false,
   webSearch: String(cfg.webSearch || ext.webSearch || 'live'),
   maxTurns: Math.min(12, Math.max(1, Number(cfg.maxTurns || ext.maxTurns || maxAnalysisTurns))),
 }
}
function isAnalysisConfig(cfg,url){
 return isLocalAnalysisConfig(cfg,url)||(cfg.external===true&&url.protocol==='https:'&&!url.hash&&
   cfg[authorized]===digest(cfg.endpoint))
}
function isLocalAnalysisConfig(cfg, url) {
  return cfg.isolatedLocal === true && url.protocol === 'http:' &&
    ['127.0.0.1', '[::1]'].includes(url.hostname) && !url.hash
}
export async function executeAnalysis(cfg, packet, signal, send = fetch, socketPath = '/run/recovery-bus/worker.sock') {
  validateAnalysisPacket(packet)
  const url=new URL(cfg.endpoint)
  requireValid(isAnalysisConfig(cfg,url) && !url.username && !url.password && url.pathname === '/v1/responses' && !url.search && cfg.apiKey && cfg.model)
  return executeReview(cfg,packet,signal,send,socketPath,validateAnalysisAnswer)
}
