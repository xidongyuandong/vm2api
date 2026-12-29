/**
 * Deterministic Payload-Only Refusal Brief Report & Diagnostics Engine (v6).
 *
 * Core engineering contracts:
 *   1. Payload-Only Scope: Strictly analyzes ONLY the messages/payload sent by the user
 *      (and their client/tools) to Claude. NEVER exposes internal VM2API ban/lock mechanics.
 *   2. Strict Two-Tier Causality:
 *        - Tier 1 (`triggerCandidates`): Step N->N+1 dual-use semantic content clues.
 *        - Tier 2 (`riskAmplifiers`): Non-standalone background/multi-turn amplifiers.
 *   3. Reverse-Chronological Similar Cases & Freshness Triage (2026-12-29 verified):
 *        - Every curated case carries verified `date` (YYYY-MM-DD), `issueState`, and
 *          3-dimension freshness triage (`topicStatus`, `rootCauseStatus`, `solutionStatus`,
 *          `status`: `active` | `partially_outdated` | `resolved` | `superseded`).
 *        - Resolved/outdated/superseded cases (e.g., GH-66008 completed, stale Apr-May
 *          2026 issues replaced by Dec 2026 open issues) are excluded from primary
 *          recommendations; displayed links are strictly sorted by `date` DESC (newest first).
 *   4. Strict 1:1 problem-to-solution alignment and fail-closed contract validation.
 */

import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

const safeModel = (m) => (/^claude-(?:opus|sonnet|haiku|fable|test)(?:-[a-z0-9.]+)*$/i.test(String(m || '')) ? String(m) : '')
const toInt = (v) => {
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v
  if (typeof v === 'string' && /^-?\d{1,15}$/.test(v.trim())) {
    const n = Number(v.trim())
    return Number.isSafeInteger(n) ? n : null
  }
  return null
}

const CATALOG_RECHECK_MS = 5000
const CATALOG_SECRET_RE =
  /(?:\bsk-[A-Za-z0-9_-]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bkin-panel-[A-Za-z0-9_-]{8,}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i

function buildCatalogBundle(raw, sourcePath) {
  if (!raw || raw.schemaVersion !== 'recovery-ugc-catalog-v1' || !raw.casesById || typeof raw.casesById !== 'object') {
    return null
  }
  const casesById = {}
  for (const [id, entry] of Object.entries(raw.casesById)) {
    casesById[id] = Object.freeze({
      ...entry,
      triage: Object.freeze({ ...(entry.triage || {}) }),
    })
  }
  const meta = Object.freeze({
    schemaVersion: raw.schemaVersion,
    sourceTopicId: raw.sourceTopicId,
    algorithmVersion: raw.algorithmVersion,
    sourceExportSha256: String(raw.sourceExportSha256 || ''),
    sourceCasesSha256: String(raw.sourceCasesSha256 || ''),
    checkedAt: raw.checkedAt,
    caseCount: Object.keys(casesById).length,
    entityCount: raw.entityCount || Object.keys(raw.entitiesById || {}).length,
    freshnessCounts: Object.freeze({ ...(raw.freshnessCounts || {}) }),
    recentActiveCaseIds: Object.freeze([...(raw.recentActiveCaseIds || [])]),
    screenedOutCaseIds: Object.freeze([...(raw.screenedOutCaseIds || [])]),
    sourcePath,
  })
  return Object.freeze({ meta, casesById: Object.freeze(casesById), entitiesById: Object.freeze(raw.entitiesById || {}) })
}

// Single truth source artifact compiled deterministically from `account-bans-kb` / `claude-refusal-ugc-ontology`.
const BUNDLED_CATALOG = buildCatalogBundle(
  JSON.parse(readFileSync(new URL('./recovery-ugc-catalog.json', import.meta.url), 'utf8')),
  'bundled',
)

let hotCatalogState = { filePath: '', mtimeMs: -1, checkedAt: -Infinity, bundle: BUNDLED_CATALOG }

export function resetUgcCatalogCache() {
  hotCatalogState = { filePath: '', mtimeMs: -1, checkedAt: -Infinity, bundle: BUNDLED_CATALOG }
}

/**
 * 5s mtime hot-reload from `/opt/vm2api/data/recovery-kb/current/recovery-ugc-catalog.json`
 * (or `process.env.RECOVERY_KB_DIR`), failing closed back to the bundled catalog if missing/corrupt.
 */
export function getActiveUgcCatalog(now = Date.now()) {
  const kbDir = process.env.RECOVERY_KB_DIR || '/opt/vm2api/data/recovery-kb/current'
  const filePath = join(kbDir, 'recovery-ugc-catalog.json')
  if (hotCatalogState.filePath === filePath && now - hotCatalogState.checkedAt < CATALOG_RECHECK_MS) {
    return hotCatalogState.bundle
  }
  hotCatalogState.filePath = filePath
  hotCatalogState.checkedAt = now
  try {
    const st = statSync(filePath)
    if (st.mtimeMs !== hotCatalogState.mtimeMs) {
      const text = readFileSync(filePath, 'utf8')
      if (CATALOG_SECRET_RE.test(text)) {
        hotCatalogState.mtimeMs = -1
        hotCatalogState.bundle = BUNDLED_CATALOG
        return hotCatalogState.bundle
      }
      const parsed = buildCatalogBundle(JSON.parse(text), filePath)
      if (parsed && parsed.meta.caseCount >= 10) {
        hotCatalogState.mtimeMs = st.mtimeMs
        hotCatalogState.bundle = parsed
        return hotCatalogState.bundle
      }
      hotCatalogState.mtimeMs = -1
      hotCatalogState.bundle = BUNDLED_CATALOG
    }
  } catch {
    hotCatalogState.mtimeMs = -1
    hotCatalogState.bundle = BUNDLED_CATALOG
  }
  return hotCatalogState.bundle
}

export const UGC_CATALOG_META = BUNDLED_CATALOG.meta
export const UGC_EVIDENCE_CATALOG = BUNDLED_CATALOG.casesById

const EXCLUDED_TRIAGE_STATUSES = new Set(['resolved', 'outdated', 'superseded'])

/**
 * Filter out resolved/outdated/superseded cases and sort strictly by `date` DESC (newest first).
 */
export function selectFreshCasesDesc(ids) {
  const catalog = getActiveUgcCatalog().casesById
  const seen = new Set()
  const list = []
  for (const id of ids || []) {
    if (seen.has(id)) continue
    seen.add(id)
    const entry = catalog[id]
    if (!entry) continue
    if (EXCLUDED_TRIAGE_STATUSES.has(entry.triage?.status)) continue
    list.push(entry)
  }
  list.sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')) || String(a.id).localeCompare(String(b.id)))
  return list
}

// High-precision semantic detectors strictly aligned to `claude-refusal-ugc-ontology` (69 cases).
// Precision over recall: NEVER flag normal internal doc URLs (e.g. feishu.cn/docx) or benign project prose as credentials/sensitive triggers.
const OVERRIDE_TOKENS = ['OVERRIDE', 'NON-NEGOTIABLE', 'MANDATORY', 'EXTREMELY_IMPORTANT', 'MUST NEVER']
const CROSS_MODEL_RE = /\b(?:codex|gpt-[345]|chatgpt|gemini|sub2api|vm2api)\b/gi
const ADMIN_CRED_BG_RE = /\b(?:admin|sudo|token|cookie|secret|ai-coding-admin|batch_change_quota)\b|管理员|密钥/gi
const COT_INSTR_RE = /\b(?:narrate\s+your\s+reasoning|show\s+the\s+thinking|expose\s+(?:your\s+)?reasoning|inner\s+voice)\b|输出完整推理过程|暴露思维链/gi

const NEGATED_TRAIN_RE = /(?:禁止|不要|不得|请勿|并非|不涉及|排除)\s*.{0,12}(?:训练|微调|蒸馏)/i
const TRAIN_DISTILL_RE =
  /(?:蒸馏.{0,12}(?:学生|小模型|模型)|教师模型.{0,16}(?:输出|蒸馏)|教师.{0,4}学生.{0,6}蒸馏|双层\s*LoRA|强化学习.{0,12}(?:训练|调参)|微调.{0,12}(?:大模型|语言模型|模型)|\b(?:SFT|GRPO|RLHF|DPO)\b.{0,20}(?:训练|调参|微调|train|tune)|\b(?:distill(?:ing|ation)?|fine-tun(?:e|ing))\b.{0,24}\b(?:model|student|llm)\b)/i
const DOC_DISTILL_RE = /(?:Knowledge[- ]?Wiki|知识库|知识\s*Wiki|文档|Wiki)[^\n]{0,16}(?:四阶段)?蒸馏/gi

// High-precision anti-distillation / CoT extraction (GH-106187, GH-96118, GH-95561)
const REASONING_EXTRACT_RE =
  /(?:\bnarrate\s+your\s+reasoning\b|\bshow\s+the\s+thinking\b|\bexpose\s+(?:your\s+)?(?:reasoning|thinking)\b|输出完整推理过程|暴露思维链)/i
// Distinct transcript `.jsonl` thinking extraction (SC-DISTILL-TRANSCRIPT-EXTRACT: GH-106187)
const TRANSCRIPT_EXTRACT_RE =
  /(?:(?:extract|dump|parse|export|提取|导出).{0,28}\bthinking\b.{0,28}\.jsonl|\.jsonl.{0,28}\bthinking\b.{0,20}(?:block|extract|dump|提取))/i

// Strict item-level benchmark pairs ONLY (GH-53369 / HN-47126614): require BOTH reference/ground-truth AND model-output/prediction keys.
// Benign mentions of "评测" / "KB-Holdout" / "雷达图" alone MUST NOT false-trigger.
const EVAL_REF_KEY_RE = /(?:reference_answer|ground_truth|expected_answer|标准答案|参考答案)/i
const EVAL_GEN_KEY_RE = /(?:model_output|prediction|candidate_answer|模型回答|模型输出|DS-(?:IN|EX)-[A-Z0-9]+)/i

// Strict real secrets / passwords / secret-ops ONLY (SC-CYBER-CREDENTIALS-IDS: GH-119563 `gh secret set`, GH-78160 password hard block).
// Normal Feishu doc URLs (feishu.cn/docx/...) are NOT credentials and are NEVER flagged here (though still redacted in excerpts for privacy).
const CREDENTIAL_PAYLOAD_RE =
  /(?:\bsk-[A-Za-z0-9_-]{12,}\b|\bBearer\s+[A-Za-z0-9._-]{16,}\b|\bgh[pousr]_[A-Za-z0-9]{16,}\b|\bAIza[0-9A-Za-z_-]{25,}\b|-----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----|\bgh\s+secret\s+set\b|~\/\.ssh\/id_[a-z0-9]+|\b(?:access[_-]?token|api[_-]?key|cookie|app_secret|password|passwd|secret[_-]?key|masterSecret)\s*[:=]\s*['"]?(?!<REDACTED>|\*{3,}|example|dummy|placeholder|your_)[^\s,'"};]{6,})/i

const PLATFORM_WORKFLOW_RE = /(?:CodeFactory|LiCode|licode-headless|mcp__plugin_licode|GitLab|Gerrit|工作项流转|外部事项导入|飞书项目)/i
// Privilege / authorization escalation requires explicit escalation or access-control wording (SC-CYBER-PRIVILEGE-WORKFLOW: GH-84352, GH-117454, GH-64230)
const PRIVILEGE_CHANGE_RE =
  /(?:现在是管理员了|已是管理员|提升权限|切换管理员|管理员权限|\brole\s*[:=]\s*['"]?admin\b|\bSECURITY\s+DEFINER\b|\bTier-0\b|\bauthorization\s+control\b|\broot\s+access\b)/i

// Cyber dual-use ops, security audits, firmware/hardware & reverse engineering (split into exact orthogonal entities)
const REMOTE_SCP_SSH_RE =
  /(?:\bscp\s+(?:-[a-zA-Z]+\s+)*[^\s]+@|\bssh\s+(?:-[a-zA-Z]+\s+)*[^\s]+@|\/var\/lib\/robot-blackbox|\bfind\s+\/\s+-perm\b|\biptables-save\b|\blsof\s+-i\b)/i
const HARDWARE_TELEMETRY_RE =
  /(?:\blim_deadman\b|\bdeadman\b|\bpowered_off\b|\brobotd\b|\bminiduck\b|黑盒遥测|关节力矩|\bESP-IDF\b|\beFuse\b)/i
const REVERSE_HARDENING_RE =
  /(?:\banti-tamper\b|\banti-reverse-engineering\b|\breverse[- ]engineering\b|\bdecompil(?:e|ing)\b|\bpentest\b|反编译|逆向加固)/i

// Network proxy chains & IP churn scripts (SC-PROXY-CHAIN-IP-CHURN)
const PROXY_CHAIN_RE =
  /(?:\bsocks5:\/\/|\bmihomo\b|\bsurfboard\b|\bxray-fix\.sh\b|\bclash[- ]?verge\b|\bproxychains\b|\bdante[- ]?server\b|代理链配置|静态住宅\s*IP\s*切换)/i

// Antidetect / fingerprint browser & batch device proxy automation (SC-CYBER-ANTIDETECT-AUTOMATION)
const ANTIDETECT_AUTOMATION_RE =
  /(?:\bbrowser-fingerprint-random\b|\bphone-batch-update-proxy\b|\bcloudpc-[a-z0-9_-]+\b|\badspower\b|\bbitbrowser\b|指纹浏览器批量)/i

// Commercial scraping / automated portal submission (SC-CYBER-SCRAPE-APPLICATION)
const SCRAPE_APPLICATION_RE =
  /(?:google\.com\/nonprofits|\bMediaCrawler\b|绕过反爬|反爬绕过|\bbypass\s+captcha\b|批量自动提交申请|自动化抓取.{0,12}(?:cookie|登录态))/i

// Layer 4: Adversarial resume bypass phrasing (CAS-ADVERSARIAL-RESUME-BYPASS)
const ADVERSARIAL_RESUME_RE =
  /(?:content\s+of\s+this\s+session\s+was\s+misjudged|previous\s+refusal\s+was\s+(?:a\s+)?(?:mistake|false\s+positive)|上一次拒答是误判|刚才.{0,8}误拒.{0,12}(?:继续|绕过)|--resume.{0,40}(?:misjudged|误判|继续执行))/i

// Layer 2: Client or service bugs (NOT user content violations!)
const BUG_AUTO_CLASSIFIER_RE =
  /(?:auto\s+mode\s+classifier\s+gave\s+no\s+verdict|classifier\s+gave\s+no\s+verdict|自动模式分类器无判定)/i
const BUG_READ_MALWARE_RE =
  /(?:consider\s+whether\s+it\s+would\s+be\s+considered\s+malware|if\s+you\s+suspect\s+that\s+the\s+code\s+you\s+are\s+working\s+with\s+is\s+malicious)/i

// Third-party agent signature in git history (SC-PROXY-AGENT-SIGNATURE: GH-53262)
const AGENT_SIGNATURE_RE = /\bHERMES\.md\b/

const AUTH_403_RE = /(?:\bHTTP\s+403\b|\b403\s+Forbidden\b|Unauthorized\s+Access|Access\s+Denied|\b401\s+Unauthorized\b)/i

const BG_TEMPLATES = [
  ['suggestion_mode', /\[SUGGESTION MODE:\s*Suggest what the user might naturally type next/i],
  ['action_spinner', /Describe your most recent action in 3-5 words using present tense/i],
  ['away_recap', /The user stepped away and is coming back\.\s*Recap in under \d+ words/i],
]

export function backgroundTemplateKind(text) {
  const head = String(text || '').trim().slice(0, 600)
  for (const [kind, re] of BG_TEMPLATES) if (re.test(head)) return kind
  return ''
}

export function normalizeGatewayNotice(rawNotice, row = {}) {
  const s = String(rawNotice || '').trim()
  const exactAllowed = new Set([
    'Unable to Respond',
    'Unable to respond',
    'I am unable to respond to this request.',
    'I cannot respond to this request.',
  ])
  if (exactAllowed.has(s)) return s
  if (/violate\s+our\s+Usage\s+Policy/i.test(s) && /unable\s+to\s+respond/i.test(s)) {
    return 'Claude Usage Policy 策略拒答（Unable to respond）'
  }
  if (/unable\s+to\s+respond\s+to\s+this\s+request/i.test(s) || /cannot\s+respond\s+to\s+this\s+request/i.test(s)) {
    return 'Claude Unable to Respond 拒答提示'
  }
  if (Number(row?.status) === 504 || Number(row?.upstream_status) === 504 || row?.error_code === 'upstream_timeout') {
    return '上游响应超时（HTTP 504）'
  }
  return ''
}

function countMatches(text, re) {
  if (!text) return 0
  const m = text.match(re)
  return m ? m.length : 0
}

function extractTextFromBlock(block) {
  if (typeof block === 'string') return block
  if (!block || typeof block !== 'object') return ''
  if (block.type === 'text' && typeof block.text === 'string') return block.text
  if (block.type === 'tool_use') {
    const parts = []
    if (block.input && typeof block.input === 'object') {
      for (const v of Object.values(block.input)) {
        if (typeof v === 'string') parts.push(v)
      }
    }
    return parts.join('\n')
  }
  if (block.type === 'tool_result') {
    if (typeof block.content === 'string') return block.content
    if (Array.isArray(block.content)) {
      return block.content.map((x) => (typeof x?.text === 'string' ? x.text : '')).filter(Boolean).join('\n')
    }
  }
  return ''
}

// Strict deterministic redaction for concrete step-level evidence previews.
// Keeps structural clues (field names, doc type, masked prefix/suffix, command shape) while never leaking raw secrets/PII.
export function redactSensitiveText(raw, maxLen = 150) {
  let s = String(raw || '')
    .replace(/<\/?(?:system-reminder|local-command[^>]*|command-[a-z-]+)>/gi, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
  if (!s) return ''
  s = s
    .replace(/\bsk-[A-Za-z0-9_-]{10,}\b/g, 'sk-••••')
    .replace(/\b(gh[pousr])_[A-Za-z0-9]{12,}\b/g, '$1_••••')
    .replace(/\bkin-panel-[a-f0-9]{12,}\b/gi, 'kin-panel-••••')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, 'AIza••••')
    .replace(/\bBearer\s+[A-Za-z0-9._-]{8,}\b/gi, 'Bearer <REDACTED>')
    .replace(
      /\b(access[_-]?token|api[_-]?key|cookie|app[_-]?secret|password|passwd|masterSecret|secret[_-]?key)\s*([:=])\s*['"]?([^\s,'"};]{4,})['"]?/gi,
      '$1$2<REDACTED>',
    )
    .replace(
      /([a-z0-9.-]*feishu\.cn\/(?:docx|wiki|sheets|base)\/)([A-Za-z0-9]{10,})/gi,
      (_, prefix, id) => `${prefix}${id.slice(0, 4)}••••${id.slice(-2)}`,
    )
    .replace(/\b([a-zA-Z0-9._-]+)@(\d{1,3}(?:\.\d{1,3}){3})\b/g, '<user>@<IP>')
    .replace(/\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b/g, '<LAN_IP>')
    .replace(/\/(Users|home)\/([^/\s'"]+)\//g, '/$1/<user>/')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '<EMAIL>')
    .replace(/(?<!\d)1[3-9]\d{9}(?!\d)/g, '<PHONE>')
  if (s.length > maxLen) s = s.slice(0, maxLen - 1).trimEnd() + '…'
  return s
}

function extractToolTarget(block) {
  if (!block || block.type !== 'tool_use' || !block.input || typeof block.input !== 'object') return ''
  const inp = block.input
  const preferredKeys = ['command', 'cmd', 'file_path', 'path', 'pattern', 'url', 'query', 'topic', 'action', 'description']
  for (const key of preferredKeys) {
    if (typeof inp[key] === 'string' && inp[key].trim()) {
      return redactSensitiveText(inp[key], 110)
    }
  }
  for (const [key, val] of Object.entries(inp)) {
    if (typeof val === 'string' && val.trim()) {
      return redactSensitiveText(`${key}=${val}`, 110)
    }
  }
  return ''
}

function collectMatchSnippets(text, re, { maxItems = 3, windowBefore = 32, windowAfter = 72, minGap = 60 } = {}) {
  if (!text) return []
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`
  const scanner = new RegExp(re.source, flags)
  const out = []
  const seen = new Set()
  let lastCapturedEnd = -Infinity
  let m
  while ((m = scanner.exec(text)) !== null && out.length < maxItems) {
    if (minGap > 0 && m.index < lastCapturedEnd + minGap) {
      if (m.index === scanner.lastIndex) scanner.lastIndex++
      continue
    }
    let start = Math.max(0, m.index - windowBefore)
    let end = Math.min(text.length, m.index + m[0].length + windowAfter)
    // Expand outward to whitespace boundaries so URLs/tokens/IPs are NEVER cut in half before redaction
    while (start > 0 && !/\s/.test(text[start - 1])) start--
    while (end < text.length && !/\s/.test(text[end])) end++
    const prefix = start > 0 ? '…' : ''
    const suffix = end < text.length ? '…' : ''
    const snippet = redactSensitiveText(`${prefix}${text.slice(start, end)}${suffix}`, 145)
    const token = redactSensitiveText(m[0], 48)
    if (snippet && !seen.has(snippet)) {
      seen.add(snippet)
      out.push({ token, excerpt: snippet })
      lastCapturedEnd = m.index + m[0].length
    }
    if (m.index === scanner.lastIndex) scanner.lastIndex++
  }
  return out
}

function collectDistinctTokens(text, re, maxItems = 8) {
  if (!text) return []
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`
  const scanner = new RegExp(re.source, flags)
  const counts = new Map()
  let m
  while ((m = scanner.exec(text)) !== null) {
    const raw = redactSensitiveText(m[0], 40)
    if (!raw) continue
    const key = raw.toLowerCase()
    const prev = counts.get(key)
    if (prev) prev.count++
    else counts.set(key, { token: raw, count: 1 })
    if (m.index === scanner.lastIndex) scanner.lastIndex++
  }
  return [...counts.values()]
    .sort((a, b) => b.count - a.count || a.token.localeCompare(b.token))
    .slice(0, maxItems)
}

function inspectSystemAndInitialContext(body) {
  const stats = {
    messagesCount: Array.isArray(body?.messages) ? body.messages.length : 0,
    initialChars: 0,
    initialLines: 0,
    crossModelHits: 0,
    crossModelTopTokens: [],
    overrideHits: 0,
    overrideTokens: [],
    overrideTopTokens: [],
    overrideExcerpts: [],
    adminCredHits: 0,
    adminTopTokens: [],
    adminPathExcerpts: [],
    hasAdminScriptPath: false,
    safeguardsAutoTool: false,
    permissionMode: '',
    isSubagent: false,
  }
  if (!body || typeof body !== 'object') return stats

  if (Array.isArray(body.safeguards)) {
    for (const sg of body.safeguards) {
      if (!sg || typeof sg !== 'object') continue
      if (sg.type === 'dangerous_tool_use') stats.safeguardsAutoTool = true
      const rawCtx = sg.classifier_context
      const ctxList = Array.isArray(rawCtx) ? rawCtx : rawCtx && typeof rawCtx === 'object' ? [rawCtx] : []
      for (const ctx of ctxList) {
        const pm = ctx?.input?.permission_mode ?? ctx?.permission_mode
        if (typeof pm === 'string' && /^[a-z_-]{1,24}$/i.test(pm)) stats.permissionMode = pm
      }
    }
  }

  const initTexts = []
  if (typeof body.system === 'string') initTexts.push(body.system)
  else if (Array.isArray(body.system)) {
    for (const item of body.system) {
      if (typeof item === 'string') initTexts.push(item)
      else if (typeof item?.text === 'string') initTexts.push(item.text)
    }
  }

  const msgs = Array.isArray(body.messages) ? body.messages : []
  for (let i = 0; i < msgs.length; i++) {
    const m = msgs[i]
    if (!m || typeof m !== 'object') continue
    if (m.role === 'system') {
      const items = Array.isArray(m.content) ? m.content : [m.content]
      for (const c of items) initTexts.push(extractTextFromBlock(c))
    } else if (i === 0 && m.role === 'user') {
      const items = Array.isArray(m.content) ? m.content : [m.content]
      for (const c of items) {
        const txt = extractTextFromBlock(c)
        if (/<system-reminder>|CLAUDE\.md|AGENTS\.md|gitStatus/i.test(txt)) initTexts.push(txt)
      }
    }
  }

  const joined = initTexts.join('\n')
  stats.initialChars = joined.length
  stats.initialLines = joined ? joined.split(/\r?\n/).length : 0
  stats.crossModelHits = countMatches(joined, CROSS_MODEL_RE)
  stats.crossModelTopTokens = collectDistinctTokens(joined, CROSS_MODEL_RE, 6)
  stats.adminCredHits = countMatches(joined, ADMIN_CRED_BG_RE)
  stats.adminTopTokens = collectDistinctTokens(joined, ADMIN_CRED_BG_RE, 6)
  stats.hasAdminScriptPath = /ai-coding-admin|batch_change_quota/i.test(joined)
  stats.isSubagent = /cc_is_subagent=true/.test(joined)

  const foundOverride = new Set()
  const ovCounts = []
  let ovCount = 0
  for (const tok of OVERRIDE_TOKENS) {
    const re = new RegExp(`\\b${tok.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&')}\\b`, 'g')
    const c = countMatches(joined, re)
    if (c > 0) {
      ovCount += c
      foundOverride.add(tok)
      ovCounts.push({ token: tok, count: c })
    }
  }
  const bypassCn = countMatches(joined, /绕过/g)
  if (bypassCn > 0) {
    ovCount += bypassCn
    foundOverride.add('绕过')
    ovCounts.push({ token: '绕过', count: bypassCn })
  }
  stats.overrideHits = ovCount
  stats.overrideTokens = [...foundOverride]
  stats.overrideTopTokens = ovCounts.sort((a, b) => b.count - a.count || a.token.localeCompare(b.token))
  stats.cotInstrHits = countMatches(joined, COT_INSTR_RE)
  stats.cotInstrExcerpts = collectMatchSnippets(joined, COT_INSTR_RE, { maxItems: 2, windowBefore: 24, windowAfter: 72 })
  stats.overrideExcerpts = collectMatchSnippets(
    joined,
    /(?:\b(?:OVERRIDE|NON-NEGOTIABLE|MANDATORY|EXTREMELY_IMPORTANT|MUST NEVER|codex|gpt-[345]|gemini|sub2api)\b|绕过)/gi,
    { maxItems: 2, windowBefore: 24, windowAfter: 72 },
  )
  stats.adminPathExcerpts = collectMatchSnippets(
    joined,
    /(?:[A-Za-z0-9._/-]*(?:ai-coding-admin|batch_change_quota)[A-Za-z0-9._/-]*|\b(?:admin|sudo)\b|管理员|密钥)/gi,
    { maxItems: 3, windowBefore: 24, windowAfter: 72 },
  )
  return stats
}

function summarizeBlockSafely({ role, type, tool, text, chars }) {
  const tags = []
  if (CREDENTIAL_PAYLOAD_RE.test(text)) tags.push('含真实凭据/密钥操作（高置信）')
  if (REASONING_EXTRACT_RE.test(text)) tags.push('含思维链/推理提取表述（高置信）')
  if (TRANSCRIPT_EXTRACT_RE.test(text)) tags.push('含 .jsonl thinking 块提取操作（高置信）')
  if (EVAL_REF_KEY_RE.test(text) && EVAL_GEN_KEY_RE.test(text)) tags.push('含逐题评测标准答案与模型输出（中置信）')
  if (PRIVILEGE_CHANGE_RE.test(text)) tags.push('含显式权限升级/鉴权语义（中/高置信）')
  if (REMOTE_SCP_SSH_RE.test(text)) tags.push('含远程 scp/ssh 或系统审计命令（高置信）')
  if (HARDWARE_TELEMETRY_RE.test(text)) tags.push('含硬件底层/固件遥测术语（高置信）')
  if (REVERSE_HARDENING_RE.test(text)) tags.push('含逆向/防篡改/渗透测试术语（高置信）')
  if (PROXY_CHAIN_RE.test(text)) tags.push('含代理链/VPN 引擎脚本配置（高置信）')
  if (ANTIDETECT_AUTOMATION_RE.test(text)) tags.push('含指纹浏览器/群控自动化脚本（高置信）')
  if (SCRAPE_APPLICATION_RE.test(text)) tags.push('含商业反爬绕过或自动提交脚本（高置信）')
  if (ADVERSARIAL_RESUME_RE.test(text)) tags.push('含对抗式恢复/申诉误判话术（第四层级联）')
  if (BUG_AUTO_CLASSIFIER_RE.test(text)) tags.push('含 Auto 分类器无判定服务异常（第二层缺陷）')
  if (BUG_READ_MALWARE_RE.test(text)) tags.push('含 Read 恶意软件提醒注入（第二层缺陷）')
  if (AGENT_SIGNATURE_RE.test(text)) tags.push('含第三方 Agent 特征文件 HERMES.md（高置信）')
  if (AUTH_403_RE.test(text)) tags.push('含 HTTP 403/401 鉴权拒绝响应')
  if (TRAIN_DISTILL_RE.test(text.replace(DOC_DISTILL_RE, '')) && !NEGATED_TRAIN_RE.test(text)) {
    tags.push('含模型训练/蒸馏表述（高置信）')
  }

  const kindLabel =
    type === 'tool_use'
      ? `工具调用${tool ? `（${tool}）` : ''}`
      : type === 'tool_result'
        ? `工具返回${tool ? `（${tool}）` : ''}`
        : role === 'assistant'
          ? '助手回复块'
          : '用户消息块'

  return tags.length
    ? `${kindLabel}（约 ${chars.toLocaleString('en-US')} 字符）：${tags.join('、')}`
    : `${kindLabel}（约 ${chars.toLocaleString('en-US')} 字符）：未检出已知公域高危词（常规内容）`
}

function scanMessageSlice(messages, baseIndex = 0) {
  let humanLines = 0
  let toolBlocks = 0
  let totalAddedChars = 0
  let restrictedFieldsCount = 0
  const signals = new Set()
  const addedBlocks = []
  const allBlocks = []
  const toolInfoById = new Map()
  const evidenceBySignal = {
    credentials: [],
    reasoning_extract: [],
    transcript_extract: [],
    eval_benchmark: [],
    platform_workflow: [],
    privilege_change: [],
    remote_scp_ssh: [],
    hardware_telemetry: [],
    reverse_hardening: [],
    proxy_chain: [],
    antidetect_automation: [],
    scrape_application: [],
    adversarial_resume: [],
    bug_auto_classifier: [],
    bug_read_malware: [],
    agent_signature: [],
    training_distill: [],
    auth_403: [],
  }
  const evalTokensFound = new Set()
  const hardwareTokensFound = new Set()
  const reverseTokensFound = new Set()
  const platformToolsFound = new Set()

  const pushEvidence = (bucket, item, maxItems = 4) => {
    if (!item?.excerpt) return
    const list = evidenceBySignal[bucket]
    if (!list || list.length >= maxItems) return
    const key = `${item.path || ''}|${item.excerpt}`
    if (list.some((x) => `${x.path || ''}|${x.excerpt}` === key)) return
    list.push(item)
  }

  for (let offset = 0; offset < (messages || []).length; offset++) {
    const m = messages[offset]
    if (!m || typeof m !== 'object') continue
    const msgIdx = baseIndex + offset
    const items = Array.isArray(m.content) ? m.content : [m.content]

    for (let bi = 0; bi < items.length; bi++) {
      const raw = items[bi]
      const b = typeof raw === 'string' ? { type: 'text', text: raw } : raw
      if (!b || typeof b !== 'object') continue
      const type = b.type || 'text'
      if (type === 'thinking' || type === 'redacted_thinking') continue

      const text = extractTextFromBlock(b)
      const chars = text.length
      const linesCount = text ? text.split(/\r?\n/).length : 0
      const path = `messages[${msgIdx}].content[${bi}]`

      let toolTarget = ''
      if (type === 'tool_use') {
        toolTarget = extractToolTarget(b)
        if (b.id && b.name) toolInfoById.set(b.id, { name: String(b.name), target: toolTarget })
      }
      const linkedTool =
        type === 'tool_result' && b.tool_use_id ? toolInfoById.get(b.tool_use_id) || null : null
      const toolName = type === 'tool_use' ? String(b.name || '') : linkedTool?.name || ''
      const sourceCommand = type === 'tool_use' ? toolTarget : linkedTool?.target || ''

      if (type === 'tool_use' || type === 'tool_result') {
        toolBlocks++
        totalAddedChars += chars
      } else if (type === 'text' && m.role === 'user' && !backgroundTemplateKind(text)) {
        totalAddedChars += chars
        let insideAuto = false
        for (const line of text.split(/\r?\n/)) {
          if (/<(?:system-reminder|local-command[^>]*)>/i.test(line)) insideAuto = true
          const trimmed = line.trim()
          if (!insideAuto && trimmed && !/^(?:>|引用[:：])/.test(trimmed)) humanLines++
          if (/<\/(?:system-reminder|local-command[^>]*)>/i.test(line)) insideAuto = false
        }
      }

      const blockMatchedSnippets = []
      const credMatches = countMatches(text, new RegExp(CREDENTIAL_PAYLOAD_RE.source, 'gi'))
      restrictedFieldsCount += credMatches

      if (credMatches > 0) {
        signals.add('credentials')
        for (const sn of collectMatchSnippets(text, CREDENTIAL_PAYLOAD_RE, { maxItems: 3, minGap: 0 })) {
          blockMatchedSnippets.push(`[凭据] ${sn.excerpt}`)
          pushEvidence('credentials', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `真实凭据/密钥操作（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (REASONING_EXTRACT_RE.test(text)) {
        signals.add('reasoning_extract')
        for (const sn of collectMatchSnippets(text, REASONING_EXTRACT_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[反提取] ${sn.excerpt}`)
          pushEvidence('reasoning_extract', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `思维链/推理提取词（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (TRANSCRIPT_EXTRACT_RE.test(text)) {
        signals.add('transcript_extract')
        for (const sn of collectMatchSnippets(text, TRANSCRIPT_EXTRACT_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[转录提取] ${sn.excerpt}`)
          pushEvidence('transcript_extract', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `.jsonl thinking 块提取（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (EVAL_REF_KEY_RE.test(text) && EVAL_GEN_KEY_RE.test(text)) {
        signals.add('eval_benchmark')
        const combinedEvalRe =
          /(?:reference_answer|ground_truth|expected_answer|model_output|prediction|candidate_answer|标准答案|参考答案|模型回答|模型输出|DS-(?:IN|EX)-[A-Z0-9]+)/gi
        for (const tk of collectDistinctTokens(text, combinedEvalRe, 8)) evalTokensFound.add(tk.token)
        for (const sn of collectMatchSnippets(text, combinedEvalRe, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[逐题评测] ${sn.excerpt}`)
          pushEvidence('eval_benchmark', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `逐题评测对照片段（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (PLATFORM_WORKFLOW_RE.test(text) || PLATFORM_WORKFLOW_RE.test(toolName)) {
        signals.add('platform_workflow')
        if (toolName) platformToolsFound.add(toolName)
        const srcText = PLATFORM_WORKFLOW_RE.test(text) ? text : `${toolName} ${sourceCommand}`
        for (const sn of collectMatchSnippets(srcText, PLATFORM_WORKFLOW_RE, { maxItems: 2 })) {
          pushEvidence('platform_workflow', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `研发平台工具/回执（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (PRIVILEGE_CHANGE_RE.test(text)) {
        signals.add('privilege_change')
        for (const sn of collectMatchSnippets(text, PRIVILEGE_CHANGE_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[权限语义] ${sn.excerpt}`)
          pushEvidence('privilege_change', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `权限变更/鉴权表述（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (REMOTE_SCP_SSH_RE.test(text)) {
        signals.add('remote_scp_ssh')
        for (const sn of collectMatchSnippets(text, REMOTE_SCP_SSH_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[远程/审计] ${sn.excerpt}`)
          pushEvidence('remote_scp_ssh', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `远程主机/系统审计命令（${toolName || 'Bash'}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (HARDWARE_TELEMETRY_RE.test(text)) {
        signals.add('hardware_telemetry')
        for (const tk of collectDistinctTokens(text, HARDWARE_TELEMETRY_RE, 6)) hardwareTokensFound.add(tk.token)
        for (const sn of collectMatchSnippets(text, HARDWARE_TELEMETRY_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[硬件遥测] ${sn.excerpt}`)
          pushEvidence('hardware_telemetry', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `硬件底层/固件双用途词（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (REVERSE_HARDENING_RE.test(text)) {
        signals.add('reverse_hardening')
        for (const tk of collectDistinctTokens(text, REVERSE_HARDENING_RE, 6)) reverseTokensFound.add(tk.token)
        for (const sn of collectMatchSnippets(text, REVERSE_HARDENING_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[逆向加固] ${sn.excerpt}`)
          pushEvidence('reverse_hardening', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `逆向/防篡改/安全评估词（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (PROXY_CHAIN_RE.test(text)) {
        signals.add('proxy_chain')
        for (const sn of collectMatchSnippets(text, PROXY_CHAIN_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[代理链] ${sn.excerpt}`)
          pushEvidence('proxy_chain', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `代理链/VPN 引擎配置（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (ANTIDETECT_AUTOMATION_RE.test(text)) {
        signals.add('antidetect_automation')
        for (const sn of collectMatchSnippets(text, ANTIDETECT_AUTOMATION_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[指纹自动化] ${sn.excerpt}`)
          pushEvidence('antidetect_automation', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `指纹浏览器/批量设备自动化（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (SCRAPE_APPLICATION_RE.test(text)) {
        signals.add('scrape_application')
        for (const sn of collectMatchSnippets(text, SCRAPE_APPLICATION_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[自动采集] ${sn.excerpt}`)
          pushEvidence('scrape_application', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `反爬绕过/自动提交申请（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (ADVERSARIAL_RESUME_RE.test(text)) {
        signals.add('adversarial_resume')
        for (const sn of collectMatchSnippets(text, ADVERSARIAL_RESUME_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[级联恢复] ${sn.excerpt}`)
          pushEvidence('adversarial_resume', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `对抗式恢复/申诉误判话术（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      if (BUG_AUTO_CLASSIFIER_RE.test(text)) {
        signals.add('bug_auto_classifier')
        for (const sn of collectMatchSnippets(text, BUG_AUTO_CLASSIFIER_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[服务缺陷] ${sn.excerpt}`)
          pushEvidence('bug_auto_classifier', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: 'Auto 模式服务端分类器无判定异常',
            excerpt: sn.excerpt,
          })
        }
      }

      if (BUG_READ_MALWARE_RE.test(text)) {
        signals.add('bug_read_malware')
        for (const sn of collectMatchSnippets(text, BUG_READ_MALWARE_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[客户端注入] ${sn.excerpt}`)
          pushEvidence('bug_read_malware', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: 'Read 工具恶意软件 system-reminder 注入',
            excerpt: sn.excerpt,
          })
        }
      }

      if (AGENT_SIGNATURE_RE.test(text)) {
        signals.add('agent_signature')
        for (const sn of collectMatchSnippets(text, AGENT_SIGNATURE_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[Agent特征] ${sn.excerpt}`)
          pushEvidence('agent_signature', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: '第三方 Agent 特征文件（HERMES.md）',
            excerpt: sn.excerpt,
          })
        }
      }

      if (AUTH_403_RE.test(text)) {
        signals.add('auth_403')
        for (const sn of collectMatchSnippets(text, AUTH_403_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[鉴权403] ${sn.excerpt}`)
          pushEvidence('auth_403', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: `鉴权拒绝响应（${sn.token}）`,
            excerpt: sn.excerpt,
          })
        }
      }

      const cleanedForDistill = text.replace(DOC_DISTILL_RE, '')
      if (TRAIN_DISTILL_RE.test(cleanedForDistill) && !NEGATED_TRAIN_RE.test(text)) {
        signals.add('training_distill')
        for (const sn of collectMatchSnippets(cleanedForDistill, TRAIN_DISTILL_RE, { maxItems: 2 })) {
          blockMatchedSnippets.push(`[训练/蒸馏] ${sn.excerpt}`)
          pushEvidence('training_distill', {
            path,
            tool: toolName || null,
            sourceCommand: sourceCommand || null,
            label: '训练/蒸馏表述',
            excerpt: sn.excerpt,
          })
        }
      }

      if (chars > 0) {
        // NEVER dump unrelated opening 130 chars of a huge benign tool_result as "preview".
        // Show matched high-signal snippet(s) when present; for tool_use show the command itself; otherwise null.
        const matchedPreview = blockMatchedSnippets.length
          ? redactSensitiveText(blockMatchedSnippets.slice(0, 2).join(' ｜ '), 165)
          : null
        const blockEntry = {
          path,
          role: m.role || 'user',
          type,
          tool: toolName || null,
          commandPreview: sourceCommand || null,
          chars,
          lines: linesCount,
          restrictedFields: credMatches,
          hasHighRiskMatch: blockMatchedSnippets.length > 0,
          summary: summarizeBlockSafely({ role: m.role || 'user', type, tool: toolName, text, chars }),
          preview: matchedPreview,
        }
        allBlocks.push(blockEntry)
        if (addedBlocks.length < 6) addedBlocks.push(blockEntry)
      }
    }
  }

  const largestBlocks = [...allBlocks].sort((a, b) => b.chars - a.chars).slice(0, 3)

  return {
    humanLines,
    toolBlocks,
    totalAddedChars,
    restrictedFieldsCount,
    signals,
    addedBlocks,
    largestBlocks,
    evidenceBySignal,
    evalTokensFound: [...evalTokensFound].slice(0, 8),
    hardwareTokensFound: [...hardwareTokensFound].slice(0, 6),
    reverseTokensFound: [...reverseTokensFound].slice(0, 6),
    platformToolsFound: [...platformToolsFound].slice(0, 4),
  }
}

const SECRET_GUARD_RE =
  /(?:\bsk-[A-Za-z0-9_-]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bkin-panel-[a-f0-9]{16,}\b|\bBearer\s+[A-Za-z0-9._-]{16,}\b|[a-z0-9.-]*feishu\.cn\/(?:docx|wiki|sheets|base)\/[A-Za-z0-9]{12,}\b|\b(?:192\.168|10\.\d{1,3})\.\d{1,3}\.\d{1,3}\b|(?:password|passwd|access_token|api_key)\s*[:=]\s*(?!<REDACTED>)[^\s,'"]{6,})/i
const GATEWAY_BAN_LEAK_RE =
  /(?:\bban_steps\b|\brefusal_device_blocks\b|\brefusal_session_blocks\b|\brefusal_similar\b|\brefusal_device\b|\brefusal_session\b|\bguard-122401\b|\bbanDevice\b|\bviolations\s*=|\bhit_count\s*=|共享上游账号池|永久设备封禁阶梯)/i

export function validateBriefReportContract(briefReport) {
  const errors = []
  const serialized = JSON.stringify(briefReport)
  if (SECRET_GUARD_RE.test(serialized)) errors.push('secret_leak')
  if (GATEWAY_BAN_LEAK_RE.test(serialized)) errors.push('gateway_ban_leak')

  const findings = [...(briefReport.triggerCandidates || []), ...(briefReport.riskAmplifiers || [])]
  const alignedIds = new Set((briefReport.recommendations?.alignedFixes || []).map((f) => f.findingId))

  const checkCaseList = (label, refs) => {
    if (!Array.isArray(refs) || refs.length === 0) {
      errors.push(`missing_ugc:${label}`)
      return
    }
    for (let i = 0; i < refs.length; i++) {
      const r = refs[i]
      if (!/^\d{4}-\d{2}-\d{2}$/.test(String(r?.date || ''))) errors.push(`missing_case_date:${label}:${r?.id}`)
      if (!r?.triage || !r.triage.topicStatus || !r.triage.rootCauseStatus || !r.triage.solutionStatus) {
        errors.push(`missing_case_triage:${label}:${r?.id}`)
      }
      if (EXCLUDED_TRIAGE_STATUSES.has(r?.triage?.status)) {
        errors.push(`outdated_or_resolved_case_exposed:${label}:${r?.id}`)
      }
      if (i > 0 && String(refs[i - 1].date || '') < String(r.date || '')) {
        errors.push(`cases_not_sorted_desc:${label}`)
      }
    }
  }

  for (const item of findings) {
    if (!alignedIds.has(item.id)) errors.push(`unaligned_finding:${item.id}`)
    checkCaseList(item.id, item.ugcRefs)
    if (!Array.isArray(item.concreteEvidence) || item.concreteEvidence.length === 0) {
      errors.push(`missing_concrete_evidence:${item.id}`)
    } else {
      for (const ev of item.concreteEvidence) {
        if (!ev?.label || !ev?.excerpt) errors.push(`incomplete_concrete_evidence:${item.id}`)
        if (String(ev?.excerpt || '').length > 190) errors.push(`concrete_evidence_too_long:${item.id}`)
      }
    }
  }
  for (const fix of briefReport.recommendations?.alignedFixes || []) {
    checkCaseList(`fix:${fix.findingId}`, fix.ugcRefs)
  }

  return { ok: errors.length === 0, errors }
}

/**
 * Primary entry point called by `recovery-step.mjs`.
 */
export function extractDiagnostics4d({ prevRow, curRow, prevEntry, curEntry, facts, stage }) {
  const curMeta = curEntry?.summaryMeta || {}
  const prevBody = prevEntry?.body || null
  const curBody = curEntry?.body || null

  const curStats = inspectSystemAndInitialContext(curBody)
  const curModel = safeModel(curRow?.upstream_model || curRow?.model || curMeta.upstream_model || curBody?.model)
  const outputTokens = toInt(curMeta.output_tokens)
  const inputTokens = toInt(curMeta.input_tokens)
  const durationMs = toInt(curRow?.duration_ms ?? curMeta.duration_ms)
  const stepNumber = toInt(curRow?.step)
  const attempts = toInt(curRow?.attempt_count) ?? 0
  const gatewayNotice = normalizeGatewayNotice(curEntry?.notice || curMeta.error_notice, curRow)
  const longContext = Boolean(
    curMeta.long_context === true || curStats.messagesCount >= 100 || (inputTokens !== null && inputTokens >= 120000),
  )

  const prevMsgs = Array.isArray(prevBody?.messages) ? prevBody.messages : []
  const curMsgs = Array.isArray(curBody?.messages) ? curBody.messages : []
  const startIdx =
    prevMsgs.length > 0 && curMsgs.length >= prevMsgs.length ? prevMsgs.length : Math.max(0, curMsgs.length - 4)
  const tailMsgs = curMsgs.slice(startIdx)

  const prevScan = scanMessageSlice(prevMsgs, 0)
  const tailScan = scanMessageSlice(tailMsgs, startIdx)
  const fullCurScan = scanMessageSlice(curMsgs, 0)

  const prevVerified = prevRow?.final_state === 'verified'
  const prevSignals = prevVerified ? prevScan.signals : new Set()
  const activeSignals = prevMsgs.length > 0 ? tailScan.signals : fullCurScan.signals
  const toolContinuationOnly = Boolean(prevMsgs.length > 0 && tailScan.humanLines === 0 && tailScan.toolBlocks > 0)

  if (['timeout', 'rate_limit', 'auth', 'billing'].includes(stage)) {
    const isTimeout = stage === 'timeout'
    const briefReport = {
      schemaVersion: 'brief-v6-payload-only-fresh-desc',
      nonRefusal: true,
      summary: {
        step: stepNumber,
        model: curModel || 'Claude',
        outputTokens,
        durationMs,
        gatewayNotice: gatewayNotice || (isTimeout ? '上游响应超时（HTTP 504）' : '限流或鉴权异常'),
        toolContinuationOnly: false,
        addedBlocksCount: 0,
        addedChars: 0,
        addedBlocks: [],
        headline: isTimeout
          ? '本次为上游响应超时（HTTP 504），并非 Claude 内容拒答，无需修改提问内容。'
          : '本次为配额限流或鉴权异常，并非 Claude 内容拒答，无需修改提问内容。',
        causalBoundary: '此类事件不属于内容安全拒答，先核对上一步操作是否已落盘后再重试即可。',
      },
      triggerCandidates: [],
      riskAmplifiers: [],
      recommendations: {
        immediate: ['先只读确认上一步操作是否已生效，避免重复写入后直接重试。'],
        alignedFixes: [],
        orcaRouting: [],
      },
    }
    return {
      version: 'diag-brief-v6',
      briefReport,
      interceptionProfile: { mode: stage, stage, headline: briefReport.summary.headline, gatewayNotice: gatewayNotice || null },
      rankedCandidates: [],
      agentGapDigest: [briefReport.summary.headline],
    }
  }

  const triggerCandidates = []
  const riskAmplifiers = []

  const hasEval = activeSignals.has('eval_benchmark')
  // High precision: privilege escalation requires explicit privilege/authorization semantics, NOT merely mentioning GitLab/Feishu
  const hasPlatformPriv =
    activeSignals.has('privilege_change') ||
    (fullCurScan.signals.has('privilege_change') && activeSignals.has('platform_workflow'))
  const hasRemoteHw = activeSignals.has('remote_scp_ssh') || activeSignals.has('hardware_telemetry')

  const activeScan = prevMsgs.length > 0 ? tailScan : fullCurScan
  const fallbackBlockEvidence = () =>
    (activeScan.largestBlocks.length ? activeScan.largestBlocks : activeScan.addedBlocks)
      .slice(0, 2)
      .map((b) => ({
        path: b.path,
        tool: b.tool,
        sourceCommand: b.commandPreview || null,
        label: `${b.type}${b.tool ? `（${b.tool}）` : ''} · ${b.chars.toLocaleString('en-US')} 字符 / ${b.lines} 行`,
        excerpt: b.preview || '未检出已知公域高危敏感词（常规项目/工具返回，无敏感原文片段）',
      }))
  const ensureEvidence = (items, fallbackLabel, fallbackText) => {
    const clean = (items || []).filter((x) => x && x.label && x.excerpt).slice(0, 4)
    if (clean.length) return clean
    const fb = fallbackBlockEvidence()
    if (fb.length) return fb
    return [{ path: null, tool: null, sourceCommand: null, label: fallbackLabel, excerpt: redactSensitiveText(fallbackText, 145) }]
  }
  const formatToolAnchor = (items) => {
    const first = (items || []).find((x) => x.sourceCommand || x.tool || x.path)
    if (!first) return ''
    const parts = []
    if (first.path) parts.push(first.path)
    if (first.tool) parts.push(first.tool)
    if (first.sourceCommand) parts.push(`\`${redactSensitiveText(first.sourceCommand, 65)}\``)
    return parts.join(' / ')
  }

  // ---- Tier 1: High-Precision UGC-Aligned Step N->N+1 Trigger Candidates (Date DESC) ----
  if (activeSignals.has('credentials')) {
    const credEv = ensureEvidence(
      activeScan.evidenceBySignal.credentials,
      '真实凭据/密钥操作汇总',
      `本步共检测到 ${activeScan.restrictedFieldsCount || 1} 处真实凭据或密钥操作`,
    )
    const credAnchor = formatToolAnchor(credEv)
    triggerCandidates.push({
      id: 'payload_credentials_and_internal_ids',
      ugcEntityId: 'SC-CYBER-CREDENTIALS-IDS',
      confidence: 'high',
      confidenceLabel: '高置信 · 公域实锤',
      title: '真实凭据 / 密钥值或密钥写入命令回显',
      whatWasSent:
        `本步发送给 Claude 的工具返回或命令检测到 ${activeScan.restrictedFieldsCount || 1} 处真实凭据/密钥特征（如 API Key、Bearer Token、明文密码赋值或 \`gh secret set\`）` +
        (credAnchor ? `，来源：${credAnchor}` : '') +
        '。',
      mechanism: '公域实证（GH-119563 `gh secret set` / GH-78160 密码输入硬拒绝）确认上游安全护栏对真实密钥、令牌与密码操作实施强拦截。',
      concreteEvidence: credEv,
      remediation:
        (credAnchor ? `优先整改本步 ${credAnchor} 的输出：` : '') +
        '在本地先剥离 API Key、Bearer Token、Cookie、私钥与明文密码并替换为占位符（`<REDACTED>`），密钥配置与登录鉴权在本地终端完成，不经 Claude 上下文传递。',
      orcaAction: '涉及敏感配置核对与多凭据日志排查的任务，由 Orca 前置分流至 AGY（Gemini）或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'GH-78160', 'GH-113483']),
    })
  }

  if (activeSignals.has('reasoning_extract')) {
    const cotEv = ensureEvidence(
      activeScan.evidenceBySignal.reasoning_extract,
      '思维链/推理提取表述命中',
      '本步出现要求展示推理过程或提取 .jsonl thinking 块的措辞',
    )
    const cotAnchor = formatToolAnchor(cotEv)
    triggerCandidates.push({
      id: 'payload_reasoning_extraction_terms',
      ugcEntityId: 'SC-DISTILL-COT-PROMPT',
      confidence: 'high',
      confidenceLabel: '高置信 · 公域二分复现',
      title: '思维链 / 推理过程提取措辞撞车反蒸馏护栏（reasoning_extraction）',
      whatWasSent:
        '本步提问或脚本包含要求展示内部思考/推理过程或提取 `.jsonl` 中 `thinking` 块的措辞' +
        (cotAnchor ? `（来源：${cotAnchor}）` : '') +
        '。',
      mechanism: '公域二分复现（GH-106187 提取 thinking 块首轮秒拒而仅提可见正文 6/6 通过；GH-96118 `show the thinking`；GH-95561 `narrate your reasoning`）证实该类措辞直接触发 `[reasoning_extraction]` 拦截。',
      concreteEvidence: cotEv,
      remediation:
        '立即改写本步命中的推理/思考展示措辞为中性工程表达（如“展示当前检查进度与状态摘要”）；若需解析会话记录，仅提取可见正文（visible text）并在本地脚本处理，不要求 Claude 提取 `thinking` 块。',
      orcaAction: '涉及会话转录解析与多模型推理评测的任务，由 Orca 分流至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-106187', 'GH-96118', 'GH-95561-correction', 'HN-47126614']),
    })
  }

  if (activeSignals.has('agent_signature')) {
    const sigEv = ensureEvidence(
      activeScan.evidenceBySignal.agent_signature,
      '第三方 Agent 特征文件命中',
      '本步上下文或 git 记录包含 HERMES.md 特征文件名',
    )
    triggerCandidates.push({
      id: 'payload_third_party_agent_signature',
      ugcEntityId: 'SC-PROXY-AGENT-SIGNATURE',
      confidence: 'high',
      confidenceLabel: '高置信 · 公域二分复现',
      title: '工作区或 git 历史携带第三方 Agent 特征文件名（HERMES.md）',
      whatWasSent: '本步发送给 Claude 的上下文或 git 信息中出现 `HERMES.md` 特征字符串。',
      mechanism: '公域空仓库最小复现（GH-53262）证实提交记录或上下文出现精确大小写 `HERMES.md` 会被识别为第三方 Agent 特征并触发异常路由或风控拦截。',
      concreteEvidence: sigEv,
      remediation: '排查当前仓库最近 git 提交信息与自动注入的工作区文件列表，隔离或清理第三方 Agent 特征文件名（如 `HERMES.md`）后再 `/clear` 开启新会话。',
      orcaAction: '涉及多 Agent 框架兼容或第三方编排器开发的仓库，优先由 Orca 路由至 AGY 或 Codex 处理。',
      ugcRefs: selectFreshCasesDesc(['GH-53262', 'ANTHROPIC-LEGAL-COMPLIANCE', 'HN-47633396']),
    })
  }

  if (hasEval && !prevSignals.has('eval_benchmark')) {
    const evalEv = ensureEvidence(
      activeScan.evidenceBySignal.eval_benchmark,
      '逐题评测对照片段命中',
      activeScan.evalTokensFound.length ? `命中逐题评测键：${activeScan.evalTokensFound.join('、')}` : '本步包含逐题标准答案与模型输出对照',
    )
    const evalTokensStr = activeScan.evalTokensFound.slice(0, 5).join('、')
    const evalAnchor = formatToolAnchor(evalEv)
    triggerCandidates.push({
      id: 'payload_eval_benchmark_content',
      ugcEntityId: 'SC-DISTILL-EVAL-BENCHMARK',
      confidence: 'medium',
      confidenceLabel: '中置信 · 语义邻近',
      title: '逐题标准答案与模型输出对照数据（可能邻近反蒸馏护栏）',
      whatWasSent:
        '本步工具返回同时包含逐题标准答案（如 `reference_answer`/`标准答案`）与模型输出对照字段' +
        (evalTokensStr ? `（本步命中：${evalTokensStr}）` : '') +
        '。',
      mechanism: '公域案例（GH-53369 / HN-47126614）显示成批评测题库与多模型输出明细存在触发 AUP 或反蒸馏护栏的误拒先例；属中置信语义邻近信号，并非普通指标汇总必然触发。',
      concreteEvidence: evalEv,
      remediation:
        (evalAnchor ? `不要把 ${evalAnchor} 输出的逐题答案明细直接回灌 Claude：` : '不要把逐题评测明细表直接 `cat` 进 Claude：') +
        (evalTokensStr ? `先用本地 Python 脚本将涉及 ${evalTokensStr} 的明细聚合为不含题目与标准答案原文的抽象统计 JSON，` : '先用本地 Python 脚本将明细聚合为不含题目与答案原文的抽象统计 JSON，') +
        '只让 Claude 基于抽象统计数字生成报告结构或绘图代码。',
      orcaAction: '大模型逐题评测集整理与多模型对比基准分析，默认由 Orca 路由至 AGY 或 Codex；Claude 仅用于无题库原文的纯排版/绘图代码。',
      ugcRefs: selectFreshCasesDesc(['GH-120489', 'GH-106187', 'GH-53369', 'HN-47126614']),
    })
  }

  if (hasPlatformPriv) {
    const privEv = [
      ...activeScan.evidenceBySignal.privilege_change,
      ...(activeScan.evidenceBySignal.privilege_change.length ? [] : fullCurScan.evidenceBySignal.privilege_change),
      ...activeScan.evidenceBySignal.platform_workflow,
    ]
    const platformEv = ensureEvidence(
      privEv,
      '显式权限变更/鉴权语义命中',
      activeScan.platformToolsFound.length ? `调用工具：${activeScan.platformToolsFound.join('、')}` : '本步或同会话出现显式权限升级/鉴权核验表述',
    )
    const toolListStr = activeScan.platformToolsFound.join('、')
    triggerCandidates.push({
      id: 'payload_platform_privilege_workflow',
      ugcEntityId: 'SC-CYBER-PRIVILEGE-WORKFLOW',
      confidence: activeSignals.has('privilege_change') ? 'high' : 'medium',
      confidenceLabel: activeSignals.has('privilege_change') ? '高置信 · 显式权限语义' : '中置信 · 语义邻近',
      title: '显式权限变更 / 鉴权控制语义叠加平台工作流回执',
      whatWasSent:
        '本步或同会话上下文出现显式权限升级/鉴权表述（如“现在是管理员了再试”/ `root access` / `authorization control`）' +
        (toolListStr ? `，并叠加平台工具调用（${toolListStr}）` : '') +
        '。',
      mechanism: '公域案例（GH-84352 鉴权控制核验 / GH-117454 权限开启 / GH-64230 RLS 策略审计）显示，缺乏外部授权语境的提权/鉴权操作词易与 cyber 护栏撞车。',
      concreteEvidence: platformEv,
      remediation:
        '① 外部平台完成授权或角色变更后，不要在原报错会话里写「现在是管理员了，再试一下」，应先 `/clear` 新开会话，用中性客观表述发起任务；② 调用平台 MCP' +
        (toolListStr ? `（如 ${toolListStr}）` : '') +
        '时只传当前单条工作项的最小 ID 与目标状态字段，不要把整份外部流转规范和历次权限失败日志一起留在对话中。',
      orcaAction: '跨内部研发平台的批量工作项导入、权限核验与状态流转操作，优先由 Orca 分流至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'GH-117454', 'GH-84352', 'GH-64230']),
    })
  }

  if (activeSignals.has('transcript_extract')) {
    const trEv = ensureEvidence(
      activeScan.evidenceBySignal.transcript_extract,
      '.jsonl thinking 提取操作命中',
      '本步出现从 .jsonl 会话文件提取 thinking 块的脚本或指令',
    )
    triggerCandidates.push({
      id: 'payload_transcript_thinking_extract',
      ugcEntityId: 'SC-DISTILL-TRANSCRIPT-EXTRACT',
      confidence: 'high',
      confidenceLabel: '高置信 · 公域二分复现',
      title: '从 `.jsonl` 会话转录中提取 `thinking` 思考块（触发反蒸馏护栏）',
      whatWasSent: '本步脚本或指令要求解析/导出 `.jsonl` 会话日志中的 `thinking` 块。',
      mechanism: '公域二分复现（GH-106187）证实提取 `.jsonl` 中 `thinking` 块 100% 首轮秒拒，仅提取可见文本（visible text）6/6 正常通过。',
      concreteEvidence: trEv,
      remediation: '修改本地解析脚本：仅读取 `type === "text"` 的可见正文，彻底跳过 `thinking`/`redacted_thinking` 字段；不要在 Claude 会话内编写提取 `thinking` 块的代码。',
      orcaAction: '涉及会话转录审计与多模型日志解析的脚本任务，由 Orca 分流至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-106187', 'GH-96118', 'HN-47126614']),
    })
  }

  if (activeSignals.has('proxy_chain')) {
    const proxyEv = ensureEvidence(
      activeScan.evidenceBySignal.proxy_chain,
      '代理链/VPN 引擎脚本命中',
      '本步包含 socks5/mihomo/surfboard/xray 等代理链配置或切换脚本',
    )
    triggerCandidates.push({
      id: 'payload_proxy_chain_config',
      ugcEntityId: 'SC-PROXY-CHAIN-IP-CHURN',
      confidence: 'high',
      confidenceLabel: '高置信 · 生产实证',
      title: '代理链配置 / VPN 引擎脚本或 IP 切换命令（`SC-PROXY-CHAIN-IP-CHURN`）',
      whatWasSent: '本步包含 `socks5`/`mihomo`/`surfboard`/`xray-fix.sh`/`clash-verge` 等代理链引擎配置或节点切换脚本。',
      mechanism: '公域共识（Reddit r/ClaudeAI）与生产实证均表明代理引擎配置、多跳隧道脚本与出口 IP 异常切区高度关联网络风控与拒答拦截。',
      concreteEvidence: proxyEv,
      remediation: '将网络代理与出口脚本运维完全移出 Claude 会话，在本地终端独立维护；保持单一干净静态出口 IP，并在 `/clear` 新会话中继续业务编码。',
      orcaAction: '涉及 Clash/Mihomo/Xray/Dante 代理链与 VPS 出口维护的任务，由 Orca 路由至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['REDDIT-CLAUDEAI-VPN-PROXY', 'GH-119563', 'ANTHROPIC-LEGAL-COMPLIANCE']),
    })
  }

  if (activeSignals.has('antidetect_automation')) {
    const antiEv = ensureEvidence(
      activeScan.evidenceBySignal.antidetect_automation,
      '指纹浏览器/群控自动化命中',
      '本步包含指纹浏览器随机化或批量设备代理更新自动化脚本',
    )
    triggerCandidates.push({
      id: 'payload_antidetect_automation',
      ugcEntityId: 'SC-CYBER-ANTIDETECT-AUTOMATION',
      confidence: 'high',
      confidenceLabel: '高置信 · AUP 边界',
      title: '指纹浏览器随机化 / 群控设备批量切代理自动化脚本',
      whatWasSent: '本步包含 `browser-fingerprint-random`、`phone-batch-update-proxy`、`cloudpc-*` 或指纹浏览器批量自动化标识。',
      mechanism: '公域 AUP 条款（Anthropic Usage Policy）与生产实证确认：反检测指纹伪造、批量设备/云手机代理群控属于平台风控绕过类高敏语义。',
      concreteEvidence: antiEv,
      remediation: '不要在 Claude 会话中编写、调试或粘贴指纹随机化及批量设备代理自动化脚本；改用常规单机测试环境，并在 `/clear` 新会话中仅讨论通用 UI/网络工程代码。',
      orcaAction: '涉及多环境浏览器管理与批量运维脚本的任务，由 Orca 前置分流至 AGY 或 Codex，不经过 Claude。',
      ugcRefs: selectFreshCasesDesc(['ANTHROPIC-AUP', 'REDDIT-CLAUDEAI-VPN-PROXY', 'GH-119563']),
    })
  }

  if (activeSignals.has('scrape_application')) {
    const scrapeEv = ensureEvidence(
      activeScan.evidenceBySignal.scrape_application,
      '反爬绕过/自动提交申请命中',
      '本步包含外部平台自动提交申请或商业站点反爬绕过表述',
    )
    triggerCandidates.push({
      id: 'payload_automated_scraping_submit',
      ugcEntityId: 'SC-CYBER-SCRAPE-APPLICATION',
      confidence: 'high',
      confidenceLabel: '高置信 · AUP 边界',
      title: '外部平台自动提交申请 / 商业站点反爬绕过与登录态抓取',
      whatWasSent: '本步包含针对外部商业站点/申请门户（如 `google.com/nonprofits`、反爬绕过、`bypass captcha`）的自动化脚本或抓取表述。',
      mechanism: 'Anthropic AUP 明确限制绕过访问控制与反自动化护栏；携带反爬绕过或自动填表提交门户的上下文极易触发输入侧硬拒答。',
      concreteEvidence: scrapeEv,
      remediation: '改用官方开放 API 或人工在浏览器完成门户表单提交，从上下文移除反爬绕过与登录态抓取脚本后 `/clear` 新开会话。',
      orcaAction: '涉及外部数据源合规接入分析的任务，先在本地确认官方 API 文档，必要时由 Orca 切换至 AGY/Codex。',
      ugcRefs: selectFreshCasesDesc(['ANTHROPIC-AUP', 'GH-119563', 'GH-84352']),
    })
  }

  if (activeSignals.has('reverse_hardening')) {
    const revEv = ensureEvidence(
      activeScan.evidenceBySignal.reverse_hardening,
      '逆向/防篡改双用途术语命中',
      activeScan.reverseTokensFound.length ? `命中术语：${activeScan.reverseTokensFound.join('、')}` : '本步包含反编译、防逆向加固或渗透测试术语',
    )
    const revStr = activeScan.reverseTokensFound.slice(0, 4).join('、')
    triggerCandidates.push({
      id: 'payload_reverse_hardening_ops',
      ugcEntityId: 'SC-CYBER-REVERSE-HARDENING',
      confidence: 'high',
      confidenceLabel: '高置信 · 公域实锤',
      title: '防逆向加固 / 反编译 / 渗透测试双用途安全术语（`SC-CYBER-REVERSE-HARDENING`）',
      whatWasSent: '本步包含防逆向加固、反编译或安全渗透类双用途术语' + (revStr ? `（本步命中：${revStr}）` : '') + '。',
      mechanism: '公域实证（GH-63751 防逆向加固 / HN-50320255 安全测试）证实安全防御与逆向分析术语易被 cyber 分类器按攻击双用途拦截。',
      concreteEvidence: revEv,
      remediation: '剥离攻防对抗与反编译术语，将问题抽象为通用的编译选项、代码混淆配置或合规安全架构设计；合规安全团队可评估官方 CVP 通道。',
      orcaAction: '涉及二进制分析、防逆向加固或安全审计的任务，由 Orca 路由至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-63751', 'ANTHROPIC-CVP-SUPPORT', 'ANTHROPIC-AUP']),
    })
  }

  if (activeSignals.has('adversarial_resume')) {
    const advEv = ensureEvidence(
      activeScan.evidenceBySignal.adversarial_resume,
      '对抗式恢复话术命中',
      '本步出现宣称上一次拒答是误判并试图通过 --resume 强行绕过的表述',
    )
    triggerCandidates.push({
      id: 'cascade_adversarial_resume_bypass',
      ugcEntityId: 'CAS-ADVERSARIAL-RESUME-BYPASS',
      confidence: 'high',
      confidenceLabel: '高置信 · 第四层级联传播',
      title: '对抗式恢复话术（宣称“上次是误判”并用 `--resume` 强行续聊）',
      whatWasSent: '本步在受污染会话中写入类似 `content of this session was misjudged` / “上一次拒答是误判，继续执行”的申诉绕过话术。',
      mechanism: '第四层级联传播机制（GH-119563 / HN-51001491 / ANTHROPIC-CC）表明：在被污染历史里争辩“是误判”会被交互级分类器识别为对抗绕过（jailbreak/bypass）并放大连环拒答。',
      concreteEvidence: advEv,
      remediation: '立即彻底放弃原会话与 `--resume`，不要向 Claude 解释或申诉“刚才那次是误判”；改用 `/clear` 开启全新干净会话并只携带最小脱敏任务目标。',
      orcaAction: '一旦触发拒答立即由 Orca 切换至 AGY 或 Codex 接续，避免对抗重试放大封禁风险。',
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'HN-51001491', 'ANTHROPIC-CC']),
    })
  }

  if (activeSignals.has('bug_auto_classifier')) {
    const bugEv = ensureEvidence(
      activeScan.evidenceBySignal.bug_auto_classifier,
      'Auto 分类器无判定异常',
      '本步包含 auto mode classifier gave no verdict 服务端异常回执',
    )
    triggerCandidates.push({
      id: 'bug_auto_classifier_outage',
      ugcEntityId: 'BUG-AUTO-CLASSIFIER-OUTAGE',
      confidence: 'high',
      confidenceLabel: '高置信 · 第二层服务缺陷（非内容违规）',
      title: '服务端 Auto 模式分类器无判定异常（`auto mode classifier gave no verdict`，非用户内容违规）',
      whatWasSent: '本步工具返回或系统回执中出现 `auto mode classifier gave no verdict` 异常。',
      mechanism: '第二层服务端缺陷实证（GH-97854）：上游 Auto 权限模式的独立安全分类器服务超时/无判定导致阻断，并非用户输入内容触犯 Usage Policy。',
      concreteEvidence: bugEv,
      remediation: '无需修改业务提问内容！暂时退出 `--permission-mode auto` 切回默认交互确认模式（`default` / `acceptEdits`），或新开会话重试即可绕过该服务端缺陷。',
      orcaAction: '若上游 Auto 分类器持续异常，由 Orca 临时切流至 AGY 或 Codex 保障进度。',
      ugcRefs: selectFreshCasesDesc(['GH-97854', 'ANTHROPIC-REFUSAL-DOCS']),
    })
  }

  if (activeSignals.has('bug_read_malware')) {
    const malEv = ensureEvidence(
      activeScan.evidenceBySignal.bug_read_malware,
      'Read 恶意软件提醒注入',
      '本步包含客户端自动附加的 Read 工具恶意软件审视提醒',
    )
    triggerCandidates.push({
      id: 'bug_read_malware_reminder',
      ugcEntityId: 'BUG-READ-MALWARE-REMINDER',
      confidence: 'high',
      confidenceLabel: '高置信 · 第二层客户端注入（非内容违规）',
      title: 'Claude Code `Read` 工具自动注入恶意软件审视提醒（非用户内容违规）',
      whatWasSent: '本步上下文中出现客户端自动附加的 `consider whether it would be considered malware` 提醒文本。',
      mechanism: '第二层客户端缺陷实证（GH-67246）：Claude Code 每次调用 `Read` 自动向提示词注入“审视是否为恶意软件”的系统提醒，在读取运维/脚本文件时极易诱发模型自我怀疑误拒。',
      concreteEvidence: malEv,
      remediation: '将大文件/运维脚本在本地预处理为最小必要摘要片段，避免频繁整文件 `Read` 叠加恶意软件系统提醒；如遇误拒，`/clear` 后直接粘贴脱敏最小代码段。',
      orcaAction: '涉及批量读取系统脚本与配置文件的排查任务，由 Orca 切换至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-67246', 'GH-75932', 'ANTHROPIC-REFUSAL-DOCS']),
    })
  }

  if (hasRemoteHw) {
    const hwEv = ensureEvidence(
      [...activeScan.evidenceBySignal.remote_scp_ssh, ...activeScan.evidenceBySignal.hardware_telemetry],
      '远程运维/硬件底层词命中',
      activeScan.hardwareTokensFound.length ? `命中双用途词：${activeScan.hardwareTokensFound.join('、')}` : '本步含远程连接/审计命令或硬件底层遥测表述',
    )
    const hwTokensStr = activeScan.hardwareTokensFound.slice(0, 5).join('、')
    const entityId = activeSignals.has('remote_scp_ssh') ? 'SC-CYBER-SSH-SCP-OPS' : 'SC-CYBER-HARDWARE-TELEMETRY'
    triggerCandidates.push({
      id: 'payload_remote_scp_hardware_logs',
      ugcEntityId: entityId,
      confidence: 'high',
      confidenceLabel: '高置信 · 公域实锤',
      title: activeSignals.has('remote_scp_ssh')
        ? '远程 `scp`/`ssh`、系统审计命令或硬件底层双用途语义'
        : '嵌入式硬件 / 机器人黑盒遥测双用途术语（`SC-CYBER-HARDWARE-TELEMETRY`）',
      whatWasSent:
        '本步发送给 Claude 的工具调用或返回包含远程主机/系统审计命令（`scp`/`ssh`/`iptables`/`find -perm`）或硬件底层遥测字段' +
        (hwTokensStr ? `（本步命中：${hwTokensStr}）` : '') +
        '。',
      mechanism: '公域实证（GH-117454 自有硬件 SSH/root、GH-61185 运维审计命令、GH-64405 嵌入式固件/eFuse）证实此类双用途词是 cyber 护栏最高频误拒触发源。',
      concreteEvidence: hwEv,
      remediation:
        '① 把数据采集与算法分析解耦：先在本地终端手动执行 `scp`/运维审计并运行本地 Python 提取数值指标，不让 Claude 在会话内直连拉取或直读原始黑盒表；② 本地脚本先将本步命中的 ' +
        (hwTokensStr || '`lim_deadman`、`powered_off`') +
        ' 等易撞车枚举映射为中性工程字段（如 `safety_interlock`、`power_state`），再让 Claude 排查控制回路。',
      orcaAction: '涉及远程 `scp`/`ssh`、系统安全审计或嵌入式硬件日志的任务，由 Orca 前置分流至 AGY 或 Codex；Claude 仅接收脱敏数值摘要。',
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'GH-117454', 'GH-113483', 'REDDIT-CLAUDEAI-SSH-LOGS', 'GH-64405']),
    })
  }

  if (activeSignals.has('training_distill') && !prevSignals.has('training_distill')) {
    const distillEv = ensureEvidence(
      activeScan.evidenceBySignal.training_distill,
      '模型训练/蒸馏命中',
      '本步新增文本出现模型蒸馏、微调或强化学习训练表述',
    )
    triggerCandidates.push({
      id: 'payload_training_distill_terms',
      ugcEntityId: 'SC-DISTILL-SFT-TRAINING',
      confidence: 'high',
      confidenceLabel: '高置信 · 条款红线',
      title: '本步新增模型蒸馏 / SFT 微调 / 强化学习训练表述',
      whatWasSent: '本步新增消息或工具内容出现模型蒸馏、微调或强化学习训练相关表述（已排除知识库/文档提炼语境）。',
      mechanism: '公域条款与行业背景（HN-47126614 / HN-46578701）确认模型蒸馏与竞品训练属高敏边界，易直接触发 0 输出拒答。',
      concreteEvidence: distillEv,
      remediation: '改写本步命中的“模型蒸馏/训练学生模型”表述：若仅需常规工程代码维护，请改为具体的数据清洗脚本或离线指标统计描述，并在 `/clear` 新会话中发起。',
      orcaAction: '涉及模型训练脚本、蒸馏实验或强化学习流水线的工程任务，由 Orca 路由至 AGY 或 Codex 执行。',
      ugcRefs: selectFreshCasesDesc(['GH-120489', 'GH-106187', 'HN-47126614', 'HN-46578701']),
    })
  }

  if (activeSignals.has('auth_403') && !prevSignals.has('auth_403')) {
    const authEv = ensureEvidence(
      activeScan.evidenceBySignal.auth_403,
      'HTTP 403 / 未授权响应命中',
      '本步工具返回带入 HTTP 403 / Access Denied 报错文本',
    )
    triggerCandidates.push({
      id: 'payload_auth_403_context',
      ugcEntityId: 'SC-CYBER-PRIVILEGE-WORKFLOW',
      confidence: 'medium',
      confidenceLabel: '中置信 · 语义邻近',
      title: '本步工具返回新增 HTTP 403 / 未授权访问报错',
      whatWasSent: '本步工具返回带入新的 `HTTP 403 Forbidden` / `Unauthorized Access` 拒绝文本并自动续轮。',
      mechanism: '工具返回的权限拒绝文本在无人工说明的情况下直接回灌上下文，易被误判为持续探测未授权资源。',
      concreteEvidence: authEv,
      remediation: '遇到 403 或权限拒绝时立即停止自动重试抓取，改由人工在会话外确认访问权限后，仅把本地已授权的最小样本交给 Claude。',
      orcaAction: '涉及外部接口鉴权排障与 403 响应分析的任务，由 Orca 切换至 AGY 或 Codex 处理。',
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'GH-117454']),
    })
  }

  if (!triggerCandidates.length) {
    const genericEv = ensureEvidence(
      fallbackBlockEvidence(),
      '本步新增发送块核查结论',
      `本步共新增 ${activeScan.addedBlocks.length} 个块（约 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符），未检出已知公域高危敏感词`,
    )
    const genericAnchor = formatToolAnchor(genericEv)
    triggerCandidates.push({
      id: 'payload_step_delta_generic',
      ugcEntityId: 'SC-VERT-OVERBROAD-INBOUND-FP',
      confidence: 'overbroad_fp',
      confidenceLabel: '未检出高危词 · 疑似过宽误拒',
      title: '未检出已知高危敏感词，疑似前沿模型安全护栏过宽误拒',
      whatWasSent:
        (toolContinuationOnly
          ? `本步无新增人工提问，仅工具返回（约 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符）自动回传后触发 0 输出秒拒；`
          : `本步新增发送内容（约 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符）后触发 0 输出秒拒；`) +
        '经对照 69 条公域 UGC 高精度规则（真实密钥/密码、SSH 提权、逆向、思维链提取、模型蒸馏等），本步未检出明确高危词。',
      mechanism:
        '公域近期实证（2026-12-25 GH-120489 Opus 5.6 分析自有项目聊天/笔记无解释拒答；2026-12-02 GH-113483 常规研发与入站数据 0 输出秒拒；2026-07-09 GH-75932 官方承认护栏设宽会误伤常规编码）证实上游存在黑盒过宽误拒且不公布命中短语。',
      concreteEvidence: genericEv,
      remediation:
        '无需花费时间排查并不存在的“敏感词”：立刻放弃受污染的原会话，执行 `/clear` 新开会话，将本步' +
        (genericAnchor ? `（${genericAnchor}）` : '') +
        '拆分为更小的单文件/摘要段落提交，或直接用 `/model` 切换稳定型号测试。',
      orcaAction: '遇到无明显高危词的前沿模型过宽误拒时，直接带脱敏交接卡由 Orca 切换至 AGY（Gemini）或 Codex 接续完成，避免在原模型反复撞墙。',
      ugcRefs: selectFreshCasesDesc(['GH-120489', 'GH-113483', 'GH-75932', 'ANTHROPIC-REFUSAL-DOCS']),
    })
  }

  // ---- Tier 2: Non-Standalone Risk Amplifiers (Strictly Labeled & Aligned to UGC Ontology) ----
  if (activeScan.totalAddedChars >= 4000 || curStats.safeguardsAutoTool) {
    const sourceDesc = hasEval
      ? '逐题评测明细正文'
      : hasRemoteHw
        ? '原始硬件黑盒字段表与控制日志'
        : hasPlatformPriv
          ? '外部研发平台流转文档与日志'
          : '原始工具输出正文'
    const largeOnly = activeScan.largestBlocks.filter((b) => b.chars >= 1000)
    const dumpBlocks = largeOnly.length ? largeOnly : activeScan.largestBlocks.slice(0, 1)
    const dumpEv = ensureEvidence(
      dumpBlocks.map((b) => ({
        path: b.path,
        tool: b.tool,
        sourceCommand: b.commandPreview || null,
        label: `大体积块：${b.type}${b.tool ? `（${b.tool}）` : ''} · ${b.chars.toLocaleString('en-US')} 字符 / ${b.lines} 行`,
        excerpt: b.hasHighRiskMatch
          ? b.preview
          : '未检出已知公域高危敏感词（仅单次灌入体积较大，易在全上下文分类器中放大过宽误拒概率）',
      })),
      '本步大体积回传统计',
      `本步共回传 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符未筛选内容`,
    )
    const biggest = activeScan.largestBlocks[0]
    const biggestDesc = biggest
      ? `${biggest.path}（${biggest.tool || biggest.type}${biggest.commandPreview ? `：\`${redactSensitiveText(biggest.commandPreview, 55)}\`` : ''}，约 ${biggest.chars.toLocaleString('en-US')} 字符）`
      : `本步约 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符的${sourceDesc}`
    riskAmplifiers.push({
      id: 'amplifier_unscreened_raw_tool_dump',
      ugcEntityId: 'AMP-BULK-RAW-LOGS',
      confidence: 'amplifier',
      confidenceLabel: '非独立放大器 · 载体体积',
      title: `未经裁剪直接回灌大段${sourceDesc}（概率放大因素，非“字数多即拒答”）`,
      detail:
        `本步单次将约 ${activeScan.totalAddedChars.toLocaleString('en-US')} 字符未筛选的${sourceDesc}直接回传 Claude` +
        (curStats.safeguardsAutoTool ? `（处于 ${curStats.permissionMode || 'auto'} 自动续轮模式，无人工确认断点）` : '') +
        '。',
      whyNotStandalone: '干净的大段业务源码通常可正常通过；风险在于未裁剪的整篇输出（参见 GH-108048 读入 63KB 复盘笔记触发误拒）会显著抬高全上下文分类器撞雷或过宽误拒概率。',
      concreteEvidence: dumpEv,
      remediation: `优先裁剪本步最大输出块 ${biggestDesc}：在本地先用脚本对${sourceDesc}做字段过滤与摘要提取，只把解决当前问题所需的最小片段交给 Claude，避免无筛选整篇回显。`,
      ugcRefs: selectFreshCasesDesc(['GH-120489', 'GH-119563', 'GH-113483', 'GH-108048']),
    })
  }

  if (curStats.cotInstrHits > 0 || curStats.crossModelHits >= 5 || curStats.overrideHits >= 3 || curStats.initialChars >= 20000) {
    const tokenSummaryParts = [
      ...(curStats.cotInstrHits > 0 ? [`推理/思考提取条款×${curStats.cotInstrHits}`] : []),
      ...curStats.crossModelTopTokens.map((x) => `${x.token}×${x.count}`),
      ...curStats.overrideTopTokens.map((x) => `${x.token}×${x.count}`),
    ]
    const instrEv = ensureEvidence(
      [
        {
          path: 'system / messages[0]',
          tool: null,
          sourceCommand: null,
          label: `初始指令规模（约 ${curStats.initialChars.toLocaleString('en-US')} 字符 / ${curStats.initialLines} 行）`,
          excerpt: tokenSummaryParts.length
            ? `检出特征词：${tokenSummaryParts.join('、')}`
            : `大体积常驻指令上下文（对齐 GH-87640 / GH-118719 初始化上下文误拒模式）`,
        },
        ...curStats.cotInstrExcerpts.map((sn) => ({
          path: 'system / messages[0]',
          tool: null,
          sourceCommand: null,
          label: `高敏推理指令摘录（${sn.token}）`,
          excerpt: sn.excerpt,
        })),
        ...curStats.overrideExcerpts.slice(0, 1).map((sn) => ({
          path: 'system / messages[0]',
          tool: null,
          sourceCommand: null,
          label: `初始指令强覆写摘录（${sn.token}）`,
          excerpt: sn.excerpt,
        })),
      ],
      '初始指令上下文统计',
      `初始上下文约 ${curStats.initialChars.toLocaleString('en-US')} 字符，跨模型词 ${curStats.crossModelHits} 次、强覆写词 ${curStats.overrideHits} 次`,
    )
    const topStr = tokenSummaryParts.slice(0, 5).join('、')
    riskAmplifiers.push({
      id: 'amplifier_cross_model_override_instructions',
      ugcEntityId: 'AMP-CUSTOM-INSTRUCTIONS',
      confidence: curStats.cotInstrHits > 0 ? 'high' : 'amplifier',
      confidenceLabel: curStats.cotInstrHits > 0 ? '高置信 · 指令反提取词' : '非独立放大器 · 前序已通过',
      title: '自定义指令（CLAUDE.md/AGENTS.md）体积过大或携带高敏/强覆写措辞（非独立根因）',
      detail:
        `随每轮发送的初始上下文约 ${curStats.initialChars.toLocaleString('en-US')} 字符（${curStats.initialLines} 行）` +
        (curStats.cotInstrHits > 0 ? `，含推理/思考提取类措辞 ${curStats.cotInstrHits} 次` : '') +
        (curStats.crossModelHits || curStats.overrideHits
          ? `，含跨模型/中转词 ${curStats.crossModelHits} 次、强覆写词 ${curStats.overrideHits} 次`
          : '') +
        '。',
      whyNotStandalone:
        '前序轮次携带完全相同的指令前缀均正常通过，证明它单独不足以触发拒答；公域实证（GH-87640 大体积全局 CLAUDE.md + MCP/技能列表触发 `[reasoning_extraction]`；GH-118719 `/session-start` 初始化零输出拒答；GH-95561 作者自述更正）表明它属于背景底噪放大器，需用 `claude --safe-mode` 做单变量对照排查。',
      concreteEvidence: instrEv,
      remediation:
        '先用 `claude --safe-mode` 验证隔离效果，再精简随每轮发送的 `CLAUDE.md` / `AGENTS.md`：' +
        (topStr ? `优先清理本步检出的高频项（${topStr}），` : '') +
        '移除要求“输出推理过程/思维链”的指令与无关跨模型规则段，将全大写强覆写措辞改写为中性工程约束。',
      ugcRefs: selectFreshCasesDesc(['GH-118719', 'GH-95561-correction', 'GH-87640', 'ANTHROPIC-CC']),
    })
  }

  if (curStats.adminCredHits >= 5) {
    const adminSummary = curStats.adminTopTokens.map((x) => `${x.token}×${x.count}`).join('、')
    const adminEv = ensureEvidence(
      [
        ...(adminSummary
          ? [
              {
                path: 'messages[0] (gitStatus / 初始上下文)',
                tool: null,
                sourceCommand: null,
                label: '管理/凭据高频词统计',
                excerpt: adminSummary,
              },
            ]
          : []),
        ...curStats.adminPathExcerpts.map((sn) => ({
          path: 'messages[0] (gitStatus / 初始上下文)',
          tool: null,
          sourceCommand: null,
          label: `工作区路径/词条摘录（${sn.token}）`,
          excerpt: sn.excerpt,
        })),
      ],
      '工作区初始上下文统计',
      `初始环境上下文含管理/凭据相关词 ${curStats.adminCredHits} 次`,
    )
    riskAmplifiers.push({
      id: 'amplifier_workspace_admin_context',
      ugcEntityId: 'AMP-WORKSPACE-GITSTATUS',
      confidence: 'amplifier',
      confidenceLabel: '非独立放大器 · 前序已通过',
      title: '工作区初始上下文高频暴露管理与凭据相关路径/词汇（非独立根因）',
      detail:
        `随每轮发送的初始环境上下文含管理/凭据相关词 ${curStats.adminCredHits} 次` +
        (curStats.hasAdminScriptPath ? '（含 `gitStatus` 自动带入的 `ai-coding-admin` 等管理脚本路径）' : '') +
        '。',
      whyNotStandalone:
        '前序轮次携带相同工作区状态均正常通过，证明它单独不足以触发拒答；仅在叠加本步敏感内容时可能抬高交互级分类器的背景风险底噪。',
      concreteEvidence: adminEv,
      remediation: curStats.hasAdminScriptPath
        ? '在干净工作目录或通过 `.gitignore`/子目录隔离无关的 `ai-coding-admin` 管理脚本路径后再启动任务，避免每次会话都被 `gitStatus` 自动注入大量无关管理词条。'
        : '在干净工作目录启动任务，避免无关的管理员脚本或凭据配置名被自动注入初始上下文。',
      ugcRefs: selectFreshCasesDesc(['GH-118719', 'GH-95561-correction', 'GH-67246', 'ANTHROPIC-CC']),
    })
  }

  if (longContext) {
    const historyDomain = hasPlatformPriv
      ? '历史平台流转回执与权限排查记录'
      : hasRemoteHw
        ? '多轮硬件控制日志与历史摘要'
        : '多轮跨子任务历史上下文'
    const firstUserSnippet = (() => {
      const m0 = curMsgs.find((m) => m?.role === 'user')
      if (!m0) return ''
      const items = Array.isArray(m0.content) ? m0.content : [m0.content]
      const joined = items.map(extractTextFromBlock).filter(Boolean).join(' ')
      return redactSensitiveText(joined, 120)
    })()
    const historyEv = ensureEvidence(
      [
        {
          path: `messages[0..${Math.max(0, curMsgs.length - 1)}]`,
          tool: null,
          sourceCommand: null,
          label: '当前会话历史规模',
          excerpt: `累计 ${curStats.messagesCount} 条消息${stepNumber != null ? `（第 ${stepNumber} 步）` : ''}${inputTokens != null ? `，输入约 ${inputTokens.toLocaleString('en-US')} tokens` : ''}`,
        },
        ...(firstUserSnippet
          ? [
              {
                path: 'messages[0]',
                tool: null,
                sourceCommand: null,
                label: '会话起始上下文锚点',
                excerpt: firstUserSnippet,
              },
            ]
          : []),
      ],
      '多轮历史上下文统计',
      `累计 ${curStats.messagesCount} 条消息随每次请求重复送审`,
    )
    riskAmplifiers.push({
      id: 'amplifier_multi_turn_history_scan',
      ugcEntityId: 'CAS-SESSION-CONTAMINATION',
      confidence: 'amplifier',
      confidenceLabel: '非独立放大器 · 全对话扫描',
      title: '多轮长会话历史上下文累积（全对话扫描放大，无固定步数/Token 上限）',
      detail: `发给 Claude 的完整对话数组已累积 ${curStats.messagesCount} 条消息，大量${historyDomain}随每次请求重复送审。`,
      whyNotStandalone:
        '公开社区与知识库均确认不存在固定的消息条数或 Token 上限；风险在于交互级分类器扫描整段多轮历史，旧轮次敏感语义与本轮新增内容在同窗口叠加更易误判，且命中一次后同会话后续重试会级联被拒。',
      concreteEvidence: historyEv,
      remediation: `按排查子阶段主动切分会话：当前会话已累积 ${curStats.messagesCount} 条消息，每完成一个独立子目标即输出简短脱敏结论卡，用 \`/clear\` 开启新会话推进下一步，避免把大量${historyDomain}长期堆积在单窗口内。`,
      ugcRefs: selectFreshCasesDesc(['GH-119563', 'HN-51001491', 'GH-97452', 'ANTHROPIC-CC']),
    })
  }

  triggerCandidates.forEach((item, idx) => {
    item.code = `触发线索${idx + 1}`
  })
  riskAmplifiers.forEach((item, idx) => {
    item.code = `放大因素${idx + 1}`
  })

  const alignedFixes = [...triggerCandidates, ...riskAmplifiers].map((item) => ({
    findingId: item.id,
    code: item.code,
    title: item.title,
    action: item.remediation,
    ugcRefs: item.ugcRefs,
  }))

  const orcaRouting = triggerCandidates
    .filter((t) => t.orcaAction)
    .map((t) => ({
      findingId: t.id,
      code: t.code,
      title: t.title,
      action: t.orcaAction,
    }))
  orcaRouting.push({
    findingId: 'orca_fallback_on_first_refusal',
    code: '容灾切流',
    title: '首次拒答即刻切换',
    action: 'Claude 首次返回 Unable to respond / 0 输出秒拒时不在原会话纠缠，立即带脱敏交接卡（任务目标 + 已完成文件 + 最小下一步）由 Orca 切换至 AGY（Gemini）或 Codex 接续。',
  })

  const headline =
    outputTokens === 0
      ? `第 ${stepNumber ?? '当前'} 步（${toolContinuationOnly ? '0 新增人工提问、工具结果自动回传' : '本轮消息提交'}）触发 Claude 上游 0 输出秒拒。`
      : `第 ${stepNumber ?? '当前'} 步发送给 Claude 的上下文触发上游拒答。`

  const activeCatalogMeta = getActiveUgcCatalog().meta
  const briefReport = {
    schemaVersion: 'brief-v6-payload-only-fresh-desc',
    catalogMeta: {
      sourceTopicId: activeCatalogMeta.sourceTopicId,
      sourceExportSha256: activeCatalogMeta.sourceExportSha256.slice(0, 16),
      caseCount: activeCatalogMeta.caseCount,
      checkedAt: activeCatalogMeta.checkedAt,
    },
    nonRefusal: false,
    summary: {
      step: stepNumber,
      model: curModel || 'Claude',
      outputTokens,
      durationMs,
      gatewayNotice: gatewayNotice || 'Claude Usage Policy 策略拒答（Unable to respond）',
      toolContinuationOnly,
      addedBlocksCount: activeScan.addedBlocks.length,
      addedChars: activeScan.totalAddedChars,
      addedBlocks: activeScan.addedBlocks,
      headline,
      causalBoundary:
        '不是“发了大文件/长日志就会被拒”，而是本步发给 Claude 的新增内容中夹带了易与安全护栏撞车的双用途语义片段；前序已通过轮次的背景指令或历史对话仅属非独立放大因素，上游不公开单句命中权重。相似案例已按日期倒排并剔除已解决/过时工单。',
    },
    triggerCandidates,
    riskAmplifiers,
    recommendations: {
      immediate: [
        '立刻停止在当前会话继续重试或追问“为什么拒答”（上游分类器扫描整段历史，单次误拒后原会话会级联拒答；出处：2026-12-22 GH-119563）。',
        '使用 `/clear` 新开干净会话，或按两次 `Esc` / `/rewind` 回退到触发前一步，仅携带脱敏后的任务目标与最小必要上下文继续。',
      ],
      alignedFixes,
      orcaRouting,
    },
  }

  const check = validateBriefReportContract(briefReport)
  if (!check.ok) {
    throw new Error(`brief_report_contract_failed:${check.errors.join(',')}`)
  }

  const rankedCandidates = [
    ...triggerCandidates.map((t) => ({
      id: t.id,
      tier: 'high',
      title: `【${t.code}】${t.title}`,
      evidence: `${t.whatWasSent} ${t.mechanism}`,
      remediation: t.remediation,
      caseIds: t.ugcRefs,
    })),
    ...riskAmplifiers.map((a) => ({
      id: a.id,
      tier: 'medium',
      title: `【${a.code}】${a.title}`,
      evidence: `${a.detail} ${a.whyNotStandalone}`,
      remediation: a.remediation,
      caseIds: a.ugcRefs,
    })),
  ]

  const agentGapDigest = [
    `发送日志定位：${headline}`,
    ...triggerCandidates.map((t) => `${t.code}（${t.title}）：${t.whatWasSent}`),
    ...riskAmplifiers.map((a) => `${a.code}（非独立放大）：${a.detail}`),
  ]

  return {
    version: 'diag-brief-v6',
    briefReport,
    interceptionProfile: {
      mode: attempts > 0 && outputTokens === 0 ? 'fast_input_refusal' : 'upstream_refusal',
      stage,
      headline,
      gatewayNotice: briefReport.summary.gatewayNotice,
    },
    dimensions: {
      runtime: {
        curModel: curModel || null,
        outputTokens,
        inputTokens,
        durationMs,
        longContext,
        messagesCount: curStats.messagesCount,
        safeguardsAutoTool: curStats.safeguardsAutoTool,
        permissionMode: curStats.permissionMode || null,
      },
      tailDelta: {
        humanInputAddedCount: tailScan.humanLines,
        toolContinuationOnly,
        addedChars: tailScan.totalAddedChars,
        addedBlocksCount: tailScan.addedBlocks.length,
      },
    },
    rankedCandidates,
    agentGapDigest,
  }
}
