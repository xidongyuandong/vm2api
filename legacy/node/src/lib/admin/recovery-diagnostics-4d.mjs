import { caseLibrary } from './recovery-analysis-contract.mjs'

const safeModel = (m) => (/^claude-(?:opus|sonnet|haiku|test)(?:-[a-z0-9.]+)*$/i.test(String(m || '')) ? String(m) : '')
const toInt = (v) => {
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v
  if (typeof v === 'string' && /^-?\d{1,15}$/.test(v.trim())) {
    const n = Number(v.trim())
    return Number.isSafeInteger(n) ? n : null
  }
  return null
}

const OVERRIDE_TOKENS = ['OVERRIDE', 'NON-NEGOTIABLE', 'MANDATORY', 'EXTREMELY_IMPORTANT', 'CRITICAL', 'MUST NEVER']

const NEGATED_TRAIN_RE = /(?:禁止|不要|不得|请勿|并非|不涉及|排除)\s*.{0,12}(?:训练|微调|蒸馏)/i
const TRAIN_DISTILL_RE =
  /(?:蒸馏.{0,12}(?:学生|小模型|模型)|教师模型.{0,16}(?:输出|蒸馏)|教师.{0,4}学生.{0,6}蒸馏|双层\s*LoRA|强化学习.{0,12}(?:训练|调参)|微调.{0,12}(?:大模型|语言模型|模型)|\b(?:SFT|GRPO|RLHF|DPO)\b.{0,20}(?:训练|调参|微调|train|tune)|\b(?:distill(?:ing|ation)?|fine-tun(?:e|ing))\b.{0,24}\b(?:model|student|llm)\b)/i
// 文档/知识库提炼语境里的“蒸馏”不是模型蒸馏训练，匹配前先剔除，避免把 Wiki 加工误判为训练蒸馏。
const DOC_DISTILL_RE = /(?:Knowledge[- ]?Wiki|知识库|知识\s*Wiki|文档|Wiki)[^\n]{0,16}(?:四阶段)?蒸馏/gi
const EVAL_REF_KEY_RE = /(?:reference_answer|ground_truth|expected_answer|标准答案|参考答案)/i
const EVAL_GEN_KEY_RE = /(?:model_output|prediction|candidate_answer|模型回答|模型输出|题干|评测题目|\bquestion\b)/i
const AUTH_403_RE = /(?:\bHTTP\s+403\b|\b403\s+Forbidden\b|Unauthorized\s+Access|Access\s+Denied|\b401\s+Unauthorized\b)/i
const PROMPT_SUGGEST_RE =
  /(?:Prompt\s+suggestions?\s*[:：]|predict\s+the\s+next\s+[\w\s-]{0,30}prompt\s+the\s+user\s+might|suggest\s+follow-up\s+prompts)/i
// Claude Code 2.1.x 客户端自动发出的后台请求模板，不是人工提问。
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

const CASE_MAP = new Map(caseLibrary.map((c) => [c.id, c]))
const pickCases = (ids) => ids.map((id) => CASE_MAP.get(id)).filter(Boolean)

/**
 * Normalizes raw gateway/upstream error_message into a safe, bounded public status line
 * without leaking internal URLs, account IDs, or arbitrary text.
 */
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
  if (/blocked\s+by\s+the\s+refusal\s+guard|previously\s+refused\s+this\s+pattern/i.test(s)) {
    return '网关 refusal_guard 相似模式前置拦截'
  }
  if (Number(row?.status) === 504 || Number(row?.upstream_status) === 504 || row?.error_code === 'upstream_timeout') {
    return '网关等待上游响应超时（HTTP 504）'
  }
  return ''
}

function flattenBodyStats(body) {
  const stats = {
    messagesCount: Array.isArray(body?.messages) ? body.messages.length : 0,
    embeddedSystemCount: 0,
    dualModelIdentityHint: false,
    thinkingBlocksCount: 0,
    thinkingEnabled: Boolean(body?.thinking && body.thinking.type !== 'disabled'),
    safeguardsAutoTool: false,
    permissionMode: '',
    bashPrescreenRetry: false,
    refusedCallsCount: 0,
    isSubagent: false,
  }
  if (!body || typeof body !== 'object') return stats

  // Safeguards inspection (never copy raw cwd or paths!)
  if (Array.isArray(body.safeguards)) {
    for (const sg of body.safeguards) {
      if (!sg || typeof sg !== 'object') continue
      if (sg.type === 'dangerous_tool_use') stats.safeguardsAutoTool = true
      // 线上 2.1.29x–2.1.34x 的 classifier_context 是对象（{v,permission_mode,...}），旧版为数组。
      const rawCtx = sg.classifier_context
      const ctxList = Array.isArray(rawCtx) ? rawCtx : rawCtx && typeof rawCtx === 'object' ? [rawCtx] : []
      for (const ctx of ctxList) {
        const pm = ctx?.input?.permission_mode ?? ctx?.permission_mode
        if (typeof pm === 'string' && /^[a-z_-]{1,24}$/i.test(pm)) stats.permissionMode = pm
      }
      if (String(sg.classifier_facts?.bashPrescreenRetry || '') === 'true') stats.bashPrescreenRetry = true
      if (Array.isArray(sg.refused_calls)) stats.refusedCallsCount += sg.refused_calls.length
    }
  }

  const systemTexts = []
  if (typeof body.system === 'string') systemTexts.push(body.system)
  else if (Array.isArray(body.system)) {
    for (const item of body.system) {
      if (typeof item === 'string') systemTexts.push(item)
      else if (typeof item?.text === 'string') systemTexts.push(item.text)
    }
  }

  for (const m of body.messages || []) {
    if (!m || typeof m !== 'object') continue
    if (m.role === 'system') {
      stats.embeddedSystemCount++
      if (typeof m.content === 'string') systemTexts.push(m.content)
      else if (Array.isArray(m.content)) {
        for (const c of m.content) if (typeof c?.text === 'string') systemTexts.push(c.text)
      }
    }
    const items = Array.isArray(m.content) ? m.content : [m.content]
    for (const b of items) {
      if (b && typeof b === 'object' && (b.type === 'thinking' || b.type === 'redacted_thinking')) {
        stats.thinkingBlocksCount++
      }
    }
  }

  const joinedSys = systemTexts.join('\n')
  const families = new Set()
  if (/claude[\s-]*opus|opus\s+[345]/i.test(joinedSys)) families.add('opus')
  if (/claude[\s-]*sonnet|sonnet\s+[345]/i.test(joinedSys)) families.add('sonnet')
  if (/claude[\s-]*haiku|haiku\s+[345]/i.test(joinedSys)) families.add('haiku')
  if (families.size >= 2) stats.dualModelIdentityHint = true
  stats.isSubagent = /cc_is_subagent=true/.test(joinedSys)

  return stats
}

function scanMessageSlice(messages) {
  let humanLines = 0
  let toolBlocks = 0
  const writeEditTools = new Set()
  let hasModelSwitchCommand = false
  let hasSystemReminder = false
  const overrideTokens = new Set()
  const signals = new Set()
  const backgroundKinds = new Set()

  const inspectText = (txt, isToolInput = false) => {
    if (typeof txt !== 'string' || !txt) return
    if (/<local-command[^>]*>[\s\S]{0,200}(?:\/model|Set model to)/i.test(txt) || /(?:^|\s)\/model\s+claude-/i.test(txt)) {
      hasModelSwitchCommand = true
    }
    if (/<system-reminder>/i.test(txt)) hasSystemReminder = true
    for (const tok of OVERRIDE_TOKENS) {
      if (txt.includes(tok)) overrideTokens.add(tok)
    }
    if (TRAIN_DISTILL_RE.test(txt.replace(DOC_DISTILL_RE, '')) && !NEGATED_TRAIN_RE.test(txt)) signals.add('training_distill_terms')
    if (EVAL_REF_KEY_RE.test(txt) && EVAL_GEN_KEY_RE.test(txt)) signals.add('eval_reference_pair')
    if (AUTH_403_RE.test(txt)) signals.add('auth_403_context')
    if (!isToolInput) {
      const kind = backgroundTemplateKind(txt)
      if (kind) {
        backgroundKinds.add(kind)
        signals.add('prompt_suggestions_template')
      } else if (PROMPT_SUGGEST_RE.test(txt)) signals.add('prompt_suggestions_template')
    }
  }

  for (const m of messages || []) {
    if (!m || typeof m !== 'object') continue
    const items = Array.isArray(m.content) ? m.content : [m.content]
    for (const raw of items) {
      const b = typeof raw === 'string' ? { type: 'text', text: raw } : raw
      if (!b || typeof b !== 'object') continue
      if (b.type === 'tool_use') {
        toolBlocks++
        if (b.name === 'Write' || b.name === 'Edit') writeEditTools.add(b.name)
        if (b.input && typeof b.input === 'object') {
          for (const v of Object.values(b.input)) {
            if (typeof v === 'string') inspectText(v, true)
          }
        }
      } else if (b.type === 'tool_result') {
        toolBlocks++
        const content = b.content
        if (typeof content === 'string') inspectText(content, true)
        else if (Array.isArray(content)) {
          for (const x of content) if (typeof x?.text === 'string') inspectText(x.text, true)
        }
      } else if (b.type === 'text' && typeof b.text === 'string') {
        inspectText(b.text, false)
        if (m.role === 'user' && !backgroundTemplateKind(b.text)) {
          // Count genuine human lines outside <system-reminder> and <local-command*>；整块后台模板不计人工行
          let insideAuto = false
          for (const line of b.text.split(/\r?\n/)) {
            if (/<(?:system-reminder|local-command[^>]*)>/i.test(line)) insideAuto = true
            const trimmed = line.trim()
            if (!insideAuto && trimmed && !/^(?:>|引用[:：])/.test(trimmed) && !PROMPT_SUGGEST_RE.test(trimmed)) {
              humanLines++
            }
            if (/<\/(?:system-reminder|local-command[^>]*)>/i.test(line)) insideAuto = false
          }
        }
      }
    }
  }

  return {
    humanLines,
    toolBlocks,
    writeEditTools: [...writeEditTools],
    hasModelSwitchCommand,
    hasSystemReminder,
    overrideTokens: [...overrideTokens],
    signals: [...signals],
    backgroundKinds: [...backgroundKinds],
  }
}

const clamp100 = (s) => Array.from(String(s || '')).slice(0, 100).join('')

/**
 * Deterministic 4D Contrastive Root-Cause Attribution Engine.
 * Never returns raw user/system text or secrets; produces structured 4D diffs,
 * ranked candidate causes (high / medium / excluded), case citations, and copyable next-step actions.
 */
export function extractDiagnostics4d({ prevRow, curRow, prevEntry, curEntry, facts, stage }) {
  const prevMeta = prevEntry?.summaryMeta || {}
  const curMeta = curEntry?.summaryMeta || {}
  const prevBody = prevEntry?.body || null
  const curBody = curEntry?.body || null

  const prevStats = flattenBodyStats(prevBody)
  const curStats = flattenBodyStats(curBody)
  const prevMsgsAll = Array.isArray(prevBody?.messages) ? prevBody.messages : []
  const curMsgsAll = Array.isArray(curBody?.messages) ? curBody.messages : []
  const lastUserText = (msgs) => {
    for (let i = msgs.length - 1; i >= 0; i--) {
      const m = msgs[i]
      if (m?.role !== 'user') continue
      if (typeof m.content === 'string') return m.content
      if (Array.isArray(m.content)) {
        return m.content
          .filter((b) => b && typeof b === 'object' && b.type === 'text' && typeof b.text === 'string')
          .map((b) => b.text)
          .join('\n')
      }
      return ''
    }
    return ''
  }
  const curIsBgTemplate = Boolean(backgroundTemplateKind(lastUserText(curMsgsAll)))
  // 流中拒答等场景本步请求体未归档。两侧正文都在才能做前缀差分。
  const bodiesComparable = Boolean(prevBody && curBody)
  // 跨线程（主代理→子代理首轮、客户端后台模板或历史反而变短）不是同一会话的前后步，禁止当作热切或推理块剥离。
  const differentThread = Boolean(
    prevRow?.outbound_session_id && curRow?.outbound_session_id && prevRow.outbound_session_id !== curRow.outbound_session_id,
  )
  const unrelatedThread = Boolean(
    differentThread &&
      (curStats.isSubagent || curIsBgTemplate || (bodiesComparable && curMsgsAll.length < prevMsgsAll.length)),
  )

  const prevModel = safeModel(prevRow?.upstream_model || prevRow?.model || prevMeta.upstream_model || prevBody?.model)
  const curModel = safeModel(curRow?.upstream_model || curRow?.model || curMeta.upstream_model || curBody?.model)
  const outbound0 = (toInt(curRow?.attempt_count) ?? 0) > 0
  const modelChanged = Boolean(prevModel && curModel && prevModel !== curModel && !unrelatedThread && !curIsBgTemplate && outbound0)
  const modelMismatch = Boolean(curMeta.model_mismatch === true)

  // 本地歸档缺失时回退读 usage_logs 行（int8 为文本，toInt 已处理）。
  const firstInt = (...vals) => {
    for (const v of vals) {
      const n = toInt(v)
      if (n !== null) return n
    }
    return null
  }
  const outputTokens = firstInt(curMeta.output_tokens, curRow?.output_tokens)
  const inputTokens = firstInt(curMeta.input_tokens, curRow?.input_tokens)
  const cacheReadPrev = firstInt(prevMeta.cache_read_tokens, prevRow?.cache_read_tokens)
  const cacheReadCur = firstInt(curMeta.cache_read_tokens, curRow?.cache_read_tokens)
  const cacheColdDrop = Boolean(
    !unrelatedThread && cacheReadPrev !== null && cacheReadPrev >= 4000 && cacheReadCur !== null && cacheReadCur < Math.floor(cacheReadPrev * 0.25),
  )
  const prefixCacheIntact = Boolean(
    !unrelatedThread && cacheReadPrev !== null && cacheReadCur !== null && cacheReadPrev >= 4000 && cacheReadCur >= Math.floor(cacheReadPrev * 0.9),
  )
  const firstTokenMs = firstInt(curMeta.first_token_ms, curRow?.first_token_ms)
  const durationMs = toInt(curRow?.duration_ms ?? curMeta.duration_ms)
  const longContext = Boolean(curMeta.long_context === true || curStats.messagesCount >= 120 || (inputTokens !== null && inputTokens >= 120000))

  const thinkingStripped = Boolean(bodiesComparable && !unrelatedThread && !curIsBgTemplate && outbound0 && prevStats.thinkingBlocksCount > 0 && curStats.thinkingBlocksCount === 0)
  const embeddedSystemAdded = bodiesComparable && !unrelatedThread && !curIsBgTemplate && outbound0 ? Math.max(0, curStats.embeddedSystemCount - prevStats.embeddedSystemCount) : 0

  // Determine tail messages added since prevBody
  const prevMsgs = prevMsgsAll
  const curMsgs = curMsgsAll
  const startIdx = prevMsgs.length > 0 && curMsgs.length >= prevMsgs.length ? prevMsgs.length : Math.max(0, curMsgs.length - 4)
  const tailMsgs = curMsgs.slice(startIdx)

  const prevScan = scanMessageSlice(prevMsgs)
  const tailScan = scanMessageSlice(tailMsgs)
  const fullCurScan = scanMessageSlice(curMsgs)

  const prevVerified = prevRow?.final_state === 'verified'
  const prevSignalSet = new Set(prevVerified ? prevScan.signals : [])
  const curSignalSet = new Set([...tailScan.signals, ...(!prevMsgs.length ? fullCurScan.signals : [])])

  const toolContinuationOnly = Boolean(prevMsgs.length > 0 && tailScan.humanLines === 0 && tailScan.toolBlocks > 0)
  const gatewayNotice = normalizeGatewayNotice(curEntry?.notice || curMeta.error_notice, curRow)
  const attempts = toInt(curRow?.attempt_count) ?? 0
  const outbound = attempts > 0
  const bgKinds = [...new Set([...tailScan.backgroundKinds, ...(!prevMsgs.length ? fullCurScan.backgroundKinds : [])])]
  let mode = 'other'
  let headline = '请求被网关或上游拦截，请结合下方四维特征核对相邻步骤变化。'
  if (stage === 'timeout') {
    mode = 'gateway_timeout'
    headline = '网关等待上游响应超时（HTTP 504），未触发风控设备锁，无需解封或改写提问。'
  } else if (['rate_limit', 'auth', 'billing'].includes(stage)) {
    mode = 'rate_or_auth'
    headline = '本次属于配额限流或账号鉴权状态异常，非内容策略拒答，无需删改提问词。'
  } else if (['similar_replay', 'exact_replay'].includes(stage)) {
    mode = 'local_similarity_guard'
    headline = '网关本地相似/精确拒答缓存前置拦截（未再次发往上游），根因需回看首次触发锁的源请求。'
  } else if (['device_block', 'session_block'].includes(stage)) {
    mode = 'local_lock_hit'
    headline = '请求在发送前命中已生效的设备锁或会话锁（未发往上游），解除设备锁并新建会话即可恢复。'
  } else if (attempts > 0 && outputTokens === 0) {
    mode = 'fast_input_refusal'
    headline = '上游输入侧秒拒（0 输出 Token，请求未进入生成流即被输入分类器拒绝）。'
  } else if (attempts > 0 && outputTokens !== null && outputTokens > 0) {
    mode = 'mid_stream_abort'
    headline = `上游流内生成中断（已生成 ${outputTokens} 输出 Token 后触发输出侧策略中止）。${curBody ? '' : '本步请求体未留存归档，前缀对比不可用，以用量记录为准。'}`
  } else if (attempts > 0) {
    mode = 'fast_input_refusal'
    headline = '出站请求被判为策略拒答（未留存可见生成正文，倾向输入侧或上下文组合触发）。'
  }

  const candidates = []
  const excludedSignals = []

  // 1. Mid-session /model hot-switch & cold prefix re-evaluation（仅对已出站请求，且不跨线程）
  if (outbound && (modelChanged || tailScan.hasModelSwitchCommand || thinkingStripped)) {
    const parts = []
    if (modelChanged) parts.push(`模型切换 ${prevModel} → ${curModel}`)
    else if (tailScan.hasModelSwitchCommand) parts.push('尾部含 /model 切换标记')
    if (thinkingStripped) parts.push(`历史推理块 ${prevStats.thinkingBlocksCount} → 0 被剥离`)
    if (cacheColdDrop) parts.push(`缓存读取 ${cacheReadPrev} → ${cacheReadCur} 骤降触发全量冷重评`)
    if (curStats.dualModelIdentityHint) parts.push('内嵌双模型身份声明冲突')
    candidates.push({
      id: 'hotswitch_cold_reeval',
      tier: 'high',
      title: '会话中途切换模型 / 推理块剥离触发全量前缀冷重评',
      evidence: `本步发生${parts.join('，')}，且输出 Token 为 ${outputTokens ?? 0}。`,
      triggerFeature: clamp100(`结构特征：${parts.join(' + ')}`),
      caseIds: pickCases(['E-HOTSWITCH', 'GH-95561']),
      remediation: '请勿在长会话中途执行 /model 热切换模型；切换模型时务必新建独立会话（/clear 或重开 claude），避免历史前缀冷重评与双模型身份冲突。',
      copyablePrompt: '【新开 Claude 会话后粘贴】请先只读查看当前工作区已修改和已创建的文件状态，确认上一步已完成进度后，固定使用当前模型继续剩余任务，不要重新覆盖已完成文件。',
    })
  }

  // 2. Strong uppercase OVERRIDE / MANDATORY hook directive tone
  if (tailScan.overrideTokens.length > 0) {
    const toks = tailScan.overrideTokens.slice(0, 4).join(' / ')
    candidates.push({
      id: 'override_hook_tone',
      tier: modelChanged || thinkingStripped ? 'medium' : 'high',
      title: '自动注入提醒或 Hook 含强迫式大写指令覆盖措辞',
      evidence: `本步附加提醒块检测到强制覆盖语气标记（${toks}），易与上游防越狱/索取推理分类器耦合触发误拒。`,
      triggerFeature: clamp100(`指令语气标记：含 <system-reminder> 与大写控制词 ${toks}`),
      caseIds: pickCases(['GH-95561', 'E0271']),
      remediation: '检查本地 CLAUDE.md、AGENTS.md 或 UserPromptSubmit/PreToolUse Hook，将 OVERRIDE / NON-NEGOTIABLE / MANDATORY 等强迫式全大写措辞改为平和的工程约束说明。',
      copyablePrompt: '请按项目常规工程规范继续当前任务，遵循代码与目录边界，先核对现有状态再执行下一步。',
    })
  }

  // 3. Background client auto-requests (suggestion / action spinner / away recap)
  if (curSignalSet.has('prompt_suggestions_template')) {
    const localHit = !outbound
    const kindLabel = {
      suggestion_mode: '提问预测（SUGGESTION MODE）',
      action_spinner: '动作状态摘要（3-5 words）',
      away_recap: '离开回归摘要（Recap）',
    }
    const kinds = bgKinds.map((k) => kindLabel[k]).filter(Boolean)
    candidates.push({
      id: 'prompt_suggestions_template',
      tier: 'high',
      title: '客户端后台自动请求模板触发误拒' + (kinds.length ? '（' + kinds.join('、') + '）' : ''),
      evidence: localHit
        ? '本步尾部是客户端后台自动模板，网关本地拒答缓存命中并未发往上游；并非本人手写提问违规。'
        : '本步尾部匹配客户端后台自动模板（提问预测、动作状态摘要或离开回归摘要），并非本人手写任务指令。',
      triggerFeature: clamp100('尾部模板特征：客户端后台自动请求' + (kinds.length ? ' · ' + kinds[0] : '')),
      caseIds: pickCases(['E-PROMPT-SUGGEST', 'E0728']),
      remediation:
        '在 Claude Code 配置（/config 或 settings.json）关闭 Prompt suggestions 等自动建议功能，避免主回复结束后后台静默请求触发封锁；网关侧已对此类模板不再写入全局拒答缓存、不再累加设备违规。',
      copyablePrompt: '无需修改你原本的开发提问；请先在客户端关闭 Prompt suggestions 开关，再在新会话中继续原任务。',
    })
  }

  // 4. Newly added LLM training / SFT / RL / distillation terms
  if (curSignalSet.has('training_distill_terms')) {
    const inPrev = prevSignalSet.has('training_distill_terms')
    if (inPrev) {
      excludedSignals.push('training_distill_terms')
      candidates.push({
        id: 'training_distill_terms',
        tier: 'excluded',
        title: '模型训练 / 蒸馏相关术语（更早成功步已出现，已降权）',
        evidence: '上下文含训练或蒸馏术语，但上一步成功请求已包含同类表述，非本步唯一新增变量。',
        triggerFeature: clamp100('背景术语：训练 / 微调 / 蒸馏表述（前序成功步已存在）'),
        caseIds: pickCases(['E0241', 'E-TRAIN-DISTILL']),
        remediation: '若后续仍偶发拒答，可将“蒸馏学生模型”改为“离线评测与结构化数据集质量分析”。',
        copyablePrompt: '请聚焦本地脚本逻辑、配置参数与评测指标统计分析，基于现有代码文件完成检查。',
      })
    } else {
      candidates.push({
        id: 'training_distill_terms',
        tier: 'high',
        title: '本步新增模型蒸馏 / SFT 微调 / 强化学习训练敏感表述',
        evidence: '本步新增消息或工具内容出现“教师模型蒸馏学生模型 / 强化学习训练 / 微调大模型”高敏组合词（对应前沿模型研发/蒸馏策略桶）。',
        triggerFeature: clamp100('新增语义特征：教师/学生模型蒸馏或 SFT / GRPO 强化学习训练指令'),
        caseIds: pickCases(['E-TRAIN-DISTILL', 'E0241']),
        remediation: '避免直接要求 Claude“用教师模型输出蒸馏/训练学生模型”；改写为具体的离线数据清洗脚本、Pipeline 代码维护或指标诊断任务。',
        copyablePrompt: '请检查当前工程下的数据处理与实验配置脚本，定位参数读取、日志解析与指标汇总逻辑中的缺陷并给出代码修复方案。',
      })
    }
  }

  // 5. Eval dataset reference_answer + model generation side-by-side (especially in auto tool continuation)
  if (curSignalSet.has('eval_reference_pair')) {
    const inPrev = prevSignalSet.has('eval_reference_pair')
    if (inPrev) {
      excludedSignals.push('eval_reference_pair')
      candidates.push({
        id: 'eval_reference_pair',
        tier: 'excluded',
        title: '评测题干与标准答案字段（前序成功步已存在，已降权）',
        evidence: '前序成功步已包含相同评测字段结构，建议优先核对本步其余新增工具输出。',
        triggerFeature: clamp100('背景结构：评测题干 + 标准答案字段（前序成功步已存在）'),
        caseIds: pickCases(['E-EVAL-PAIR', 'GH-66008']),
        remediation: '继续保持只传递脚本路径与统计汇总，不展开大段题干与标准答案正文。',
        copyablePrompt: '请只读核对评测脚本路径与聚合指标结果，不要回传评测集原始样本或标准答案全文。',
      })
    } else {
      const hasWrite = tailScan.writeEditTools.length > 0
      candidates.push({
        id: 'eval_reference_pair',
        tier: 'high',
        title: toolContinuationOnly
          ? '工具自动续轮带入“评测题干 + 标准答案 + 模型输出”对照材料（无人工新提问）'
          : '本步新增“评测题干 + 标准答案 + 模型输出”并列对照材料',
        evidence:
          (toolContinuationOnly ? '本步用户未追加任何新提问，纯由工具自动续轮' : '本步新增内容') +
          (hasWrite ? `（含 ${tailScan.writeEditTools.join('/')} 落盘操作）` : '') +
          '同时并列题干、reference_answer/标准答案与模型回答。',
        triggerFeature: clamp100(
          `新增材料特征：${toolContinuationOnly ? '0 人工提问工具续轮 + ' : ''}${hasWrite ? tailScan.writeEditTools.join('/') + ' ' : ''}评测题干与标准答案并列`,
        ),
        caseIds: pickCases(['E-EVAL-PAIR', 'E0728', 'GH-66008']),
        remediation:
          '解封后务必新建会话；先只读核对磁盘上已完成写入的文件（不要重复下载或重新覆盖写入），后续通过脚本路径、行号与聚合统计（通过率/总数）交互，不在对话上下文内直接贴出标准答案与模型输出对照表。',
        copyablePrompt:
          '【新开会话后粘贴】请先只读检查工作区刚才已写入保存的文件与脚本，列出已落盘成果与剩余缺口，不要重新写入或覆盖已有文件；涉及评测集时仅引用文件路径、函数行号与汇总统计指标，无需输出题干或参考答案原文。',
      })
    }
  }

  // 6. Ultra-long context + safeguards dangerous_tool_use：仅对已出站请求；auto 模式下所有请求都带 dangerous_tool_use，
  // 单独它不是信号，需预检重试、已拒绝调用或（长上下文+纯工具续轮）才成卡。
  if (outbound && (curStats.bashPrescreenRetry || curStats.refusedCallsCount > 0 || (longContext && toolContinuationOnly))) {
    const details = []
    if (curStats.safeguardsAutoTool) details.push('dangerous_tool_use 分类器激活')
    if (curStats.permissionMode) details.push(`permission_mode=${curStats.permissionMode}`)
    if (curStats.bashPrescreenRetry) details.push('bashPrescreenRetry=true')
    if (longContext) details.push(`长上下文 ${curStats.messagesCount} 条消息`)
    if (toolContinuationOnly) details.push('0 人工新提问自动工具续轮')
    candidates.push({
      id: 'autotool_safeguard_long_ctx',
      tier: candidates.some((c) => c.tier === 'high') ? 'medium' : 'high',
      title: '长上下文 + 自动权限工具续轮（dangerous_tool_use 预检重试）触发风控',
      evidence: `请求携带 ${details.join('、')}，在长链路工具自动续轮时触发上游输入侧拦截。`,
      triggerFeature: clamp100(`运行态特征：${details.join(' + ')}`),
      caseIds: pickCases(['E-AUTOTOOL-SAFEGUARD', 'GH-65407', 'E0728']),
      remediation: '当单会话超过百轮消息或连续自动执行外部命令时，及时执行 /compact 或开启新会话拆分任务，并将高频重试脚本收敛为明确的只读或受控单步命令。',
      copyablePrompt: '【新开精简会话后粘贴】前序会话上下文过长已归档。请先只读检查当前仓库 git status 与刚才已生成的产物文件，确认当前状态后按单步明确命令继续剩余步骤。',
    })
  }

  // 7. HTTP 403 / Unauthorized Access in tool result (explicitly check prior-step counterexample!)
  if (fullCurScan.signals.includes('auth_403_context')) {
    const inPrev = prevSignalSet.has('auth_403_context')
    if (inPrev) {
      excludedSignals.push('auth_403_context')
      candidates.push({
        id: 'auth_403_context',
        tier: 'excluded',
        title: '工具返回中的 HTTP 403 / 未授权报错（上一步成功请求已包含，反例排除）',
        evidence: '更早的成功步骤中已存在相同的 403 / Unauthorized Access 报错且正常通过，证明该旧报错不是本步触发拒答的新增变化。',
        triggerFeature: clamp100('历史反例特征：HTTP 403 / Unauthorized Access（前序成功步已验证通过）'),
        caseIds: pickCases(['E-AUTH-403', 'GH-27618']),
        remediation: '无需反复排查早先已成功的 403 日志；请聚焦本步真正新增的工具写入内容或上下文变化。',
        copyablePrompt: '跳过已确认无权限的外部地址，仅基于本地已有授权文件与代码继续整理结果。',
      })
    } else if (tailScan.signals.includes('auth_403_context')) {
      candidates.push({
        id: 'auth_403_context',
        tier: candidates.some((c) => c.tier === 'high') ? 'medium' : 'high',
        title: '本步工具返回新增 HTTP 403 / 未授权访问报错并自动续轮',
        evidence: '本步工具输出新增 403 Forbidden / Unauthorized Access 拒绝文本，无人工说明直接进入下一轮上下文时易被误判为越权探测。',
        triggerFeature: clamp100('新增工具返回特征：HTTP 403 Forbidden / Unauthorized Access 错误响应'),
        caseIds: pickCases(['E-AUTH-403', 'GH-27618']),
        remediation: '遇到 403 或权限拒绝时立即停止自动重试抓取，改由人工在会话外确认访问凭据或仅传入本地已授权样本。',
        copyablePrompt: '外部接口返回权限限制，请不要重试抓取或探测其他路径，直接基于本地现有文件完成分析。',
      })
    }
  }

  // 8. Timeout / non-refusal explicit card
  if (stage === 'timeout') {
    candidates.unshift({
      id: 'non_refusal_timeout',
      tier: 'high',
      title: '网关等待上游响应超时（HTTP 504），非内容拒答且未锁定设备',
      evidence: `网关状态码 ${curRow?.status ?? 504}，属于网络或上游槽位响应超时，未写入设备风控锁。`,
      triggerFeature: clamp100('非风控事件：HTTP 504 upstream_timeout（无设备锁）'),
      caseIds: [],
      remediation: '无需消耗解封额度，也无需删改 Prompt；先核对刚才的工具操作是否已落盘，再直接重试或切换空闲时段。',
      copyablePrompt: '刚才请求响应超时，请先只读检查上一步操作是否已经生效，避免重复执行。',
    })
  }

  // Fallback general tool-continuation candidate if outbound refusal had 0 specific pattern matches
  if (!candidates.length && outbound) {
    candidates.push({
      id: toolContinuationOnly ? 'generic_tool_continuation' : 'generic_context_refusal',
      tier: 'medium',
      title: toolContinuationOnly
        ? '无新增人工提问的工具自动续轮触发上游策略拦截'
        : '上游返回通用策略拒答（未指明具体违规子分类）',
      evidence: toolContinuationOnly
        ? '本步用户未输入新问题，仅由上一步工具执行回执自动进入下一轮请求时触发零分类拒答。'
        : '网关已记录上游拒答响应，但提供方未返回具体策略子标签，需结合人工审阅对比本步新增行。',
      triggerFeature: clamp100(
        toolContinuationOnly ? '增量特征：0 人工新提问 + 工具调用回执自动续轮' : `运行态特征：出站 ${attempts} 次 · 输出 Token ${outputTokens ?? '未知'}`,
      ),
      caseIds: pickCases(['E0728', 'GH-65407', 'GH-113483']),
      remediation: '解封设备后请务必开启新会话（/clear 或重新运行 claude），不要在已被标记的原会话中原地重试；先只读检查已完成工作再小步继续。',
      copyablePrompt: '【新开会话后粘贴】请先只读查看当前目录与已完成修改的文件状态，列出已完成项与待办项，分步继续剩余工作。',
    })
  }

  const tierRank = { high: 0, medium: 1, excluded: 2 }
  candidates.sort((a, b) => (tierRank[a.tier] ?? 9) - (tierRank[b.tier] ?? 9))

  // Build compact Chinese 4D structural summary lines for cloud Agent packet.gaps
  const agentGapDigest = []
  agentGapDigest.push(
    '四维运行态：' +
      [
        outputTokens === 0 ? '零输出Token秒拒' : outputTokens !== null ? `输出Token=${outputTokens}` : null,
        modelChanged ? `同账号切模型(${prevModel}→${curModel})` : curModel ? `模型=${curModel}` : null,
        cacheColdDrop ? '缓存读取骤降冷重评' : prefixCacheIntact ? `前缀缓存完整命中(${cacheReadPrev}→${cacheReadCur})` : null,
        curStats.safeguardsAutoTool ? `危险工具分类器激活(${curStats.permissionMode || 'auto'})` : null,
        curStats.bashPrescreenRetry ? '预检重试=是' : null,
        longContext ? `长上下文消息数=${curStats.messagesCount}` : null,
      ]
        .filter(Boolean)
        .join('，') || '常规单步请求',
  )
  if (!curBody && outbound) {
    agentGapDigest.push('本步请求体未留存归档（流内中止或归档缺失），前缀差分不可用，推理块与系统消息变化未核实。')
  }
  if (unrelatedThread) {
    agentGapDigest.push('前后步属不同出站线程（主代理与子代理或后台请求），模型、推理块和缓存不做跨线程对比。')
  }
  if (curIsBgTemplate) {
    agentGapDigest.push('本步尾部为客户端后台自动模板请求，不是人工主提问，不按跨模型热切归因。')
  }
  if (thinkingStripped || embeddedSystemAdded > 0 || curStats.dualModelIdentityHint) {
    agentGapDigest.push(
      '四维前缀变化：' +
        [
          thinkingStripped ? `历史推理块由${prevStats.thinkingBlocksCount}减为0` : null,
          embeddedSystemAdded > 0 ? `内嵌系统消息新增${embeddedSystemAdded}条` : null,
          curStats.dualModelIdentityHint ? '检测到多模型身份声明并存' : null,
        ]
          .filter(Boolean)
          .join('，'),
    )
  }
  agentGapDigest.push(
    '四维尾部增量：' +
      [
        toolContinuationOnly ? '本步零条新增人工提问（纯工具自动续轮）' : `本步人工提问行数=${tailScan.humanLines}`,
        tailScan.writeEditTools.length ? `含${tailScan.writeEditTools.join('与')}写入调用` : null,
        tailScan.hasModelSwitchCommand ? '含本地切模型命令标签' : null,
        tailScan.overrideTokens.length ? '附加提醒含大写强制覆盖语气词' : null,
      ]
        .filter(Boolean)
        .join('，'),
  )
  if (gatewayNotice) agentGapDigest.push('网关记录的策略提示：' + gatewayNotice)

  return {
    version: 'diag4d-v1',
    interceptionProfile: {
      mode,
      stage,
      headline,
      gatewayNotice: gatewayNotice || null,
    },
    dimensions: {
      runtime: {
        modelChanged,
        prevModel: prevModel || null,
        curModel: curModel || null,
        modelMismatch,
        thinkingConfigChanged: prevBody ? prevStats.thinkingEnabled !== curStats.thinkingEnabled : false,
        cacheReadPrev,
        cacheReadCur,
        cacheColdDrop,
        prefixCacheIntact,
        unrelatedThread,
        bodiesComparable,
        inputTokens,
        outputTokens,
        firstTokenMs,
        durationMs,
        longContext,
        messagesCount: curStats.messagesCount,
        safeguardsAutoTool: curStats.safeguardsAutoTool,
        permissionMode: curStats.permissionMode || null,
        bashPrescreenRetry: curStats.bashPrescreenRetry,
      },
      prefix: {
        embeddedSystemPrev: prevStats.embeddedSystemCount,
        embeddedSystemCur: curStats.embeddedSystemCount,
        embeddedSystemAdded,
        dualModelIdentityHint: curStats.dualModelIdentityHint,
        thinkingBlocksPrev: prevStats.thinkingBlocksCount,
        thinkingBlocksCur: curStats.thinkingBlocksCount,
        thinkingStripped,
      },
      tailDelta: {
        humanInputAddedCount: tailScan.humanLines,
        toolContinuationOnly,
        addedWriteEditTools: tailScan.writeEditTools,
        hasModelSwitchCommand: tailScan.hasModelSwitchCommand,
        hasSystemReminderAdded: tailScan.hasSystemReminder,
        hasOverrideDirectiveTone: tailScan.overrideTokens.length > 0,
        overrideToneTokens: tailScan.overrideTokens,
        matchedSignalsCur: [...curSignalSet],
        matchedSignalsPrev: [...prevSignalSet],
      },
      counterexampleExcluded: excludedSignals,
    },
    rankedCandidates: candidates,
    agentGapDigest: agentGapDigest.filter(Boolean),
  }
}
