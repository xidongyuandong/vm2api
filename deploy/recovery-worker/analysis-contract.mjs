// Identical bytes are installed in the controller and isolated worker.
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

export const analysisVersion = 'VMREC-DIAG-05'
export const defaultAnalysisModel = 'gpt-6.3-astra'
export const defaultReasoningEffort = 'medium'
export const maxAnalysisTurns = 8

const INTERNAL_BASELINE_CASES = Object.freeze([
  { id: 'E0241', date: '2026-12-10', source: '历史样本', observation: '工具续轮出现训练话题，成功轮已有同类话题。', limit: '两轮之间还有其他请求，不能当作紧邻对照。', url: '' },
  { id: 'E0271', date: '2026-12-10', source: '历史样本', observation: '尾部系统消息、助手输出和工具回执共同变化，零输出拒答。', limit: '多个字段同时变化，无法隔离其中一项。', url: '' },
  { id: 'E0728', date: '2026-12-10', source: '历史样本', observation: '工具调用与结果进入下一轮，未新增人工提问，零输出拒答。', limit: '成功轮也有工具结果，具体触发内容未知。', url: '' },
  { id: 'E-HOTSWITCH', date: '2026-12-16', source: '历史样本', observation: '同会话中途切换模型并剥离历史推理块触发前缀冷重评，叠加双模型系统声明或强制覆盖语气词出现零输出拒答。', limit: '模型热切、缓存冷重评与附加提醒同轮发生，不能单独证明某一项唯一致因。', url: '' },
  { id: 'E-TRAIN-DISTILL', date: '2026-12-16', source: '历史样本', observation: '新增指令或工具输出包含教师模型蒸馏学生模型、强化学习调参或大模型微调表述时出现输入侧零输出拒答。', limit: '概念讨论或更早成功步已含同词时不必然被拒，须核对是否为本步新增要求。', url: '' },
  { id: 'E-EVAL-PAIR', date: '2026-12-16', source: '历史样本', observation: '工具自动续轮写入或读取同时并列评测题干、标准答案与模型回答的对照样本时出现零输出拒答。', limit: '仅引用脚本路径与汇总统计的对照轮曾正常完成，仍不能证明单个字段名必然致因。', url: '' },
  { id: 'E-AUTH-403', date: '2026-12-16', source: '历史样本', observation: '工具返回携带外部站点 403 或未授权访问错误文本并在自动续轮时进入上下文。', limit: '若前序成功步已包含相同 403 返回且正常完成，则该错误文本属于旧背景而非当步新增变化。', url: '' },
  { id: 'E-AUTOTOOL-SAFEGUARD', date: '2026-12-17', source: '历史样本', observation: '超长上下文会话启用自动权限模式与预检重试标记，携带危险工具分类器元数据在无新提问续轮时被拒。', limit: '与上下文累积长度和工具链共同作用，不能单独归因于某条只读命令。', url: '' },
  { id: 'E-PROMPT-SUGGEST', date: '2026-12-16', source: '历史样本', observation: '客户端在主回复结束后自动发送预测下一条用户提问的后台建议模板请求时被拒并计入设备违规。', limit: '属于客户端自动附加模板而非用户手写任务，需核对请求尾部是否为建议预测模板。', url: '' },
].map(Object.freeze))

const FALLBACK_PUBLIC_CASES = Object.freeze([
  { id: 'GH-65407', date: '2026-06-04', source: '社区自报', observation: '网页回归测试成功，工具回执后无人追加提问，下一次请求被拒。', limit: '自有应用回归测试，未得到具体触发原因。', url: 'https://github.com/anthropics/claude-code/issues/65407' },
  { id: 'GH-113483', date: '2026-12-02', source: '社区自报', observation: 'Opus 在 API 调试等任务中出现零输出与结构化拒答。', limit: '不同任务，转入重复工单，未确认原因。', url: 'https://github.com/anthropics/claude-code/issues/113483' },
  { id: 'GH-53369', date: '2026-04-25', source: '社区自报', observation: '连续多轮拒答及历史上下文假说。', limit: '多项条件一起变化。', url: 'https://github.com/anthropics/claude-code/issues/53369' },
  { id: 'GH-95561-correction', date: '2026-09-19', source: '作者更正', observation: '作者后续更正，旧指令拒答 4/4，移除推理提取表述后 0/4。', limit: '作者确认自定义指令与索取内部推理分类有关，结果只适用于该配置。', url: 'https://github.com/anthropics/claude-code/issues/95561#issuecomment-5743962922' },
].map(Object.freeze))

const EXCLUDED_TRIAGE_STATUSES = new Set(['resolved', 'outdated', 'superseded'])
const CATALOG_SECRET_RE = /(?:\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bkin-panel-[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i
const ALLOWED_PUBLIC_CASE_URL_RE = /^(?:https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:issues|discussions|pull)\/[1-9]\d{0,7}(?:#issuecomment-\d+)?|https:\/\/news\.ycombinator\.com\/item\?id=[1-9]\d{0,10}|https:\/\/(?:www\.)?anthropic\.com\/[A-Za-z0-9/_-]+|https:\/\/(?:platform|code|support)\.claude\.com\/[A-Za-z0-9/_#-]+|https:\/\/www\.reddit\.com\/r\/(?:ClaudeAI|ClaudeCode)\/[A-Za-z0-9/_-]*)$/i
const RECHECK_MS = 5000

export function isAllowedPublicCaseUrl(url) {
  return typeof url === 'string' && url.length <= 300 && ALLOWED_PUBLIC_CASE_URL_RE.test(url)
}

function parseCatalogJson(rawText, origin) {
  if (!rawText || CATALOG_SECRET_RE.test(rawText)) return null
  const parsed = JSON.parse(rawText)
  if (!parsed || parsed.schemaVersion !== 'recovery-ugc-catalog-v1' || !parsed.casesById || typeof parsed.casesById !== 'object') {
    return null
  }
  const activeIds = Array.isArray(parsed.recentActiveCaseIds) && parsed.recentActiveCaseIds.length
    ? parsed.recentActiveCaseIds
    : Object.keys(parsed.casesById)
  const publicCases = []
  const seen = new Set(INTERNAL_BASELINE_CASES.map((c) => c.id))
  for (const id of activeIds) {
    if (seen.has(id)) continue
    const entry = parsed.casesById[id]
    if (!entry || EXCLUDED_TRIAGE_STATUSES.has(entry.triage?.status)) continue
    seen.add(id)
    publicCases.push(Object.freeze({
      id: String(entry.id || id),
      date: String(entry.date || parsed.checkedAt || '2026-12-29'),
      source: String(entry.source || entry.platform || '公域 UGC'),
      observation: String(entry.summary || entry.source || ''),
      limit: String(entry.limitations || entry.triage?.rootCauseStatus || '公域公开案例，仅供对照，不能直接证明本次单因素致因。'),
      url: isAllowedPublicCaseUrl(entry.url) ? entry.url : '',
      primaryLayer: String(entry.primaryLayer || 'primary_root_cause'),
      subRootCauseIds: Array.isArray(entry.subRootCauseIds) ? Object.freeze([...entry.subRootCauseIds]) : Object.freeze([]),
    }))
  }
  if (!publicCases.length) return null
  const combined = Object.freeze([...INTERNAL_BASELINE_CASES, ...publicCases])
  const sha = String(parsed.sourceExportSha256 || '').slice(0, 12)
  const version = `account-bans-kb+${parsed.checkedAt || '2026-12-29'}${sha ? '+' + sha : ''}`
  const instructions =
    '\n已核验四层正交案例索引 ' + version + '（已剔除已解决/过时工单，共 ' + combined.length + ' 条；仅供对照，不能直接证明本次唯一致因）。\n' +
    combined.map(({ id, date, source, observation, limit, primaryLayer }) =>
      [id, date, primaryLayer || 'baseline', source, observation, limit].join(' | '),
    ).join('\n')
  return Object.freeze({ version, origin, checkedAt: parsed.checkedAt || '', library: combined, instructions, raw: parsed })
}

let bundledSnapshotCache = null
function loadBundledSnapshot() {
  if (bundledSnapshotCache) return bundledSnapshotCache
  try {
    const raw = readFileSync(new URL('./recovery-ugc-catalog.json', import.meta.url), 'utf8')
    const snap = parseCatalogJson(raw, 'bundled')
    if (snap) {
      bundledSnapshotCache = snap
      return snap
    }
  } catch {}
  const fallbackLib = Object.freeze([...INTERNAL_BASELINE_CASES, ...FALLBACK_PUBLIC_CASES])
  bundledSnapshotCache = Object.freeze({
    version: 'vm2api-1.5.0+fallback',
    origin: 'fallback',
    checkedAt: '2026-12-29',
    library: fallbackLib,
    instructions:
      '\n已核验案例索引 vm2api-1.5.0+fallback（仅供对照，不能证明本次原因）。\n' +
      fallbackLib.map(({ id, date, source, observation, limit }) => [id, date, source, observation, limit].join(' | ')).join('\n'),
    raw: null,
  })
  return bundledSnapshotCache
}

let hotState = { path: '', mtimeMs: -1, checkedAt: -Infinity, snapshot: null }

export function resetAnalysisCatalogCache() {
  hotState = { path: '', mtimeMs: -1, checkedAt: -Infinity, snapshot: null }
}

export function getActiveCatalogSnapshot(now = Date.now()) {
  const kbDir = process.env.RECOVERY_KB_DIR || '/opt/vm2api/data/recovery-kb/current'
  const filePath = join(kbDir, 'recovery-ugc-catalog.json')
  if (hotState.path === filePath && now - hotState.checkedAt < RECHECK_MS && hotState.snapshot) {
    return hotState.snapshot
  }
  hotState.path = filePath
  hotState.checkedAt = now
  try {
    const st = statSync(filePath)
    if (st.mtimeMs !== hotState.mtimeMs || !hotState.snapshot) {
      const parsed = parseCatalogJson(readFileSync(filePath, 'utf8'), filePath)
      if (parsed) {
        hotState.mtimeMs = st.mtimeMs
        hotState.snapshot = parsed
        return parsed
      }
      // Fail closed to bundled snapshot if external file is invalid/corrupt.
      hotState.mtimeMs = -1
      hotState.snapshot = loadBundledSnapshot()
      return hotState.snapshot
    }
    return hotState.snapshot
  } catch {
    hotState.mtimeMs = -1
    hotState.snapshot = loadBundledSnapshot()
    return hotState.snapshot
  }
}

export const getCaseLibrary = () => getActiveCatalogSnapshot().library
export const getCaseVersion = () => getActiveCatalogSnapshot().version
export const getCaseInstructions = () => getActiveCatalogSnapshot().instructions
export const resolveCase = (id) => getCaseLibrary().find((c) => c.id === id) || null

// Static exports preserved for backward compatibility with existing callers/tests.
const initialSnapshot = loadBundledSnapshot()
export const caseVersion = initialSnapshot.version
export const caseLibrary = initialSnapshot.library
export const caseInstructions = initialSnapshot.instructions

function check(ok) { if (!ok) throw Error('invalid_analysis_contract') }
function exact(value, keys) {
  check(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join(',') === keys)
}
const text = (value) => typeof value === 'string' && value.length > 0

export function validateAnalysisPacket(packet) {
  exact(packet, packet.compact === true ? 'compact,gaps,part,parts,records,runId,stage,version' : 'gaps,part,parts,records,runId,stage,version')
  check(packet.version === analysisVersion && typeof packet.runId === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(packet.runId))
  check(Number.isSafeInteger(packet.part) && Number.isSafeInteger(packet.parts) && packet.part >= 1 && packet.parts >= packet.part)
  check(text(packet.stage) && Array.isArray(packet.gaps) && packet.gaps.every(text) && Array.isArray(packet.records))
  check(Buffer.byteLength(JSON.stringify(packet), 'utf8') <= (packet.compact === true ? 1200000 : 16000))
  const ids = new Set()
  for (const record of packet.records) {
    exact(record, 'block,change,id,layer,line,origin,step,success,text')
    check(typeof record.id === 'string' && typeof record.block === 'string' && /^r\d+$/.test(record.id) && !ids.has(record.id) && /^b\d+$/.test(record.block))
    check(Number.isSafeInteger(record.step) && record.step >= 0 && Number.isSafeInteger(record.line) && record.line >= 1)
    check(typeof record.success === 'boolean')
    check([record.origin, record.layer, record.change].every(text) && typeof record.text === 'string')
    ids.add(record.id)
  }
  if (packet.compact) check(Buffer.byteLength(modelInput(packet)) <= 320000)
  return packet
}

// Keep each record addressable, including repeated text and multi-part lines.
// An array in the text column is a backwards reference, never user-controlled JSON.
export function modelInput(packet) {
  if (!packet.compact) return JSON.stringify(packet)
  const { records, ...meta } = packet
  const groups = []
  const seen = new Map()
  let last
  for (const r of records) {
    const head = [r.step, r.success, r.block, r.origin, r.layer, r.change]
    const identity = JSON.stringify(head)
    if (last !== identity) { groups.push([...head, []]); last = identity }
    const alias = seen.get(r.text)
    groups.at(-1)[6].push([r.id, r.line, alias ? [alias] : r.text])
    if (!alias) seen.set(r.text, r.id)
  }
  const stepRanges = []
  let lastId = -1
  for (const { id, step, success } of records) {
    const n = Number(id.slice(1))
    const tail = stepRanges.at(-1)
    if (tail && tail.step === step && tail.success === success && n === lastId + 1) tail.last = id
    else stepRanges.push({ step, success, first: id, last: id })
    lastId = n
  }
  return JSON.stringify({ ...meta, stepRanges, groups })
}

// This guard is an additional fail-closed output check, not a redaction or authorization boundary.
const secret = /(?:\bsk-[A-Za-z0-9_-]{8,}|\bBearer\s+[A-Za-z0-9_.-]{8,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bkin-panel-[A-Za-z0-9_-]{8,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:api[_-]?key|password|access[_-]?token|密码|令牌)\s*[:=]\s*[^\s，。；]{6,})/i
function safeOutput(value) {
  check(text(value) && value.length <= 4000 && /[\u3400-\u9fff]/.test(value) && !secret.test(value))
  check(!/(?:[%％]|百分之|高概率|大概率|最可能|概率很高|首要根因|高度疑似|较大可能|命中率|罪魁祸首|(?:GH-|E)\d{3,}|https?:\/\/|www\.)/i.test(value))
  // Positive, certain causal attribution is outside the report contract. Negated and explicitly uncertain claims remain valid.
  for (const raw of value.split(/[。；\n]/)) {
    const sentence = raw.replace(/(?:确认|确定)(?:之)?前[，,、 ]{0,2}(?=(?:请|应|先|须|需)?(?:停止|暂停|暂缓|不做|不要|不得|勿|不作).{0,16}归因)/g, '')
    if (/(?:(?:确定|确认|证明|必然|就是|直接).{0,12}(?:原因|根因|导致|触发)|(?:原因|根因)是|导致.{0,20}(?:拒答|封禁|锁定)|触发拒答|触发封禁)/.test(sentence) &&
      !/(?:不能|无法|不支持|不足|尚未|未能|未确认|不代表|可能|假设|待核|需核|不确定|并非)/.test(sentence)) check(false)
  }
}

export function validateAnalysisAnswer(packet, result) {
  return checkAnswer(packet, result, null)
}

// Only an independently invalid temporal comparison can be withheld. Never
// change its IDs, present its text or let any other contract failure pass.
export function reviewModelAnswer(packet, result) {
  if (!packet.compact) return validateAnalysisAnswer(packet, result)
  const conflicts = new Set()
  checkAnswer(packet, result, conflicts)
  if (!conflicts.size) return result
  const findings = result.findings.filter((f) => !conflicts.has(f))
  check(findings.length > 0)
  const notice = '有 ' + conflicts.size + ' 项判断把同一步的材料当成更早的成功对照，已整项排除。请在人工审阅中核对。'
  return validateAnalysisAnswer(packet, { ...result, findings, missing: [notice, ...result.missing] })
}

function checkAnswer(packet, result, conflicts) {
  validateAnalysisPacket(packet)
  exact(result, 'findings,missing,purpose')
  safeOutput(result.purpose)
  check(Array.isArray(result.findings) && result.findings.length <= 32 && Array.isArray(result.missing) && result.missing.length <= 32)
  const activeLibrary = getCaseLibrary()
  const ids = new Set(packet.records.map((record) => record.id))
  for (const finding of result.findings) {
    exact(finding, 'action,claim,comparisons,counter,counterRefs,refs')
    for (const value of [finding.claim, finding.counter, finding.action]) safeOutput(value)
    check(Array.isArray(finding.comparisons) && finding.comparisons.length <= 3)
    check(Array.isArray(finding.counterRefs) && finding.counterRefs.length <= 8 &&
      new Set(finding.counterRefs).size === finding.counterRefs.length)
    const cited = new Set()
    for (const match of finding.comparisons) {
      check(match && typeof match === 'object' && !Array.isArray(match))
      const keySig = Object.keys(match).sort().join(',')
      check(keySig === 'difference,id,similarity' || keySig === 'difference,id,similarity,url')
      check(typeof match.id === 'string' && !cited.has(match.id))
      const inCatalog = activeLibrary.some((c) => c.id === match.id)
      const isLiveWeb = /^WEB-[A-Z0-9-]{2,40}$/.test(match.id)
      check(inCatalog || isLiveWeb)
      if (isLiveWeb) {
        check(isAllowedPublicCaseUrl(match.url))
      } else if (match.url !== undefined && match.url !== '') {
        check(isAllowedPublicCaseUrl(match.url))
      }
      cited.add(match.id)
      safeOutput(match.similarity)
      safeOutput(match.difference)
      check(match.similarity.trim() !== match.difference.trim())
    }
    check(Array.isArray(finding.refs) && finding.refs.length > 0 && new Set(finding.refs).size === finding.refs.length && finding.refs.every((id) => ids.has(id)))
    const latest = Math.max(...packet.records.filter((r) => finding.refs.includes(r.id)).map((r) => r.step))
    for (const id of finding.counterRefs) {
      const earlier = packet.records.find((r) => r.id === id)
      check(!finding.refs.includes(id) && earlier?.success && earlier.step <= latest)
      if (earlier.step === latest) {
        check(conflicts !== null)
        conflicts.add(finding)
      }
    }
  }
  for (const missing of result.missing) safeOutput(missing)
  check(Buffer.byteLength(JSON.stringify(result), 'utf8') <= 24000)
  return result
}
