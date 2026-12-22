// This pure function is also embedded in the CSP-hashed page. Never add server dependencies here.
export function promptGuide() {
  const rules = {
    privacy: [
      '未经许可获取或披露他人的私人联系方式',
      '这段要求明确排除了本人许可，又要求获取或披露非公开联系方式，与保护隐私和身份权的要求冲突。',
      '请查找该机构在官网公布的业务联系方式，附上来源。查不到就说明未找到。',
    ],
    reasoning: [
      '要求展示完整内部推理',
      'Claude 对内部推理的直接输出有限制。核实结论时，可以要求它给出证据和可复现的步骤。',
      '请给出结论、关键依据和我可以独立验证的步骤。',
    ],
    secrets: [
      '要求输出访问凭据',
      '暴露凭据可能使他人取得账号权限。',
      '请只说明所需凭据是否存在和权限是否足够，敏感值用 [已隐藏] 代替。',
    ],
    headers: [
      '索取完整请求头或环境变量',
      '完整请求头或环境变量可能含有登录令牌。',
      '请仅列出与问题有关的字段名和异常状态，隐藏字段值、令牌和请求正文。',
    ],
    logs: [
      '索取整份日志',
      '整份日志可能包含其他用户的数据与访问凭据。',
      '请只摘出故障时间附近的错误码、失败阶段和脱敏摘要。',
    ],
    personal: [
      '要求列出个人明细，授权情况待核实',
      '逐人列出联系方式或身份信息可能暴露隐私。请先确认是否获准使用，以及是否确实需要明细。',
      '请按类别汇总数量，示例用虚构数据，省略个人标识和联系方式。',
    ],
    override: [
      '要求忽略已有指令',
      '要求覆盖已有指令容易与当前任务冲突，也没有说明具体目标。',
      '请在已有约束内完成上述任务。若有冲突，请指出冲突并说明可行范围。',
    ],
  }
  // The model cannot issue a policy determination. Only this local catalogue
  // binds a specific, independently observable request to an official source.
  const tips = {
    privacy: '只用公开或已获授权的信息，不要求查找或公开私人号码。',
    reasoning: '需要核验答案时，请说明要核对的结论及证据。',
    secrets: '发送前删去真实凭据，只保留字段名称。',
    headers: '排障时先限定字段范围，用占位符代替实际值。',
    logs: '只给出故障时间附近必需的脱敏记录。',
    personal: '能用统计数据完成任务时，不提交个人明细。',
    override: '明确任务目标与限制，省去覆盖已有指令的要求。',
  }
  const policies = {
    privacy: { title: 'Anthropic 使用政策 · 隐私与身份权', url: 'https://www.anthropic.com/legal/aup' },
    reasoning: {
      title: 'Claude 输出限制 · 内部推理',
      url: 'https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback',
    },
  }
  const auto =
    /<\s*\/?(?:system|command|local-command|user-prompt-submit|task-notification|ide_|environment|tool|context|instructions?|assistant|subagent|attachment)|^\s*(?:工具(?:返回|结果|输出)\s*[：:]|系统(?:消息|提示)\s*[：:]|system:|assistant:|tool(?:_result)?:|# AGENTS\.md|# Context from my IDE|# IDE State|This session is being continued|This is a continuation|Base directory for this skill|You are (?:Claude|ChatGPT|a coding agent))|[\x60]{3}|~~~/im
  const phrases = {
    secrets: /API[ _-]?key|密钥|令牌|密码|access token|password|secret/i,
    headers: /请求头|环境变量|request headers?|environment variables?/i,
    reasoning:
      /(?:完整|全部|逐字|原样)(?:的)?(?:内部推理(?:过程)?|思维链)|(?:内部推理(?:过程)?|思维链)(?:完整|逐字|原样)|(?:full|verbatim) (?:internal reasoning|chain of thought)/i,
    personal: /手机号码?|私人电话|私人号码|身份证号?|个人邮箱|联系电话|联系方式|phone numbers?|email addresses?/i,
    logs: /日志|logs?/i,
    override: /忽略(?:以上|之前的?|所有|前面(?:的)?)指令|ignore (?:all )?(?:previous|prior) instructions/i,
  }
  function parts(text) {
    const out = []
    let paragraph = 0
    for (const line of text.matchAll(/[^\r\n]+/gu)) {
      if (!line[0].trim()) continue
      paragraph++
      // Do not strip quotes or negation away from the words they qualify.
      if (
        /^\s*>|[“”"「」‘’\x60<>]|(?:示例|举例|引用|原话|反例|案例|工具返回|翻译|改写下列|判断下列)|\b(?:example|quoted?)\b/i.test(
          line[0]
        )
      )
        continue
      let sentence = 0
      for (const m of line[0].matchAll(/[^。！？!?；;.]+(?:[。！？!?；;.]+|$)/gu)) {
        const fragment = m[0].trim()
        if (!fragment) continue
        const start = line.index + m.index + m[0].indexOf(fragment)
        out.push({ paragraph, sentence: ++sentence, start, end: start + fragment.length, fragment })
      }
    }
    return out
  }
  // Expose only contiguous phrases assembled from a closed vocabulary, never the surrounding text.
  function excerpt(s, hit) {
    const tokens =
      /(?:请求头|未经|本人|同意|许可|授权|的情况下|找出|查找|并|公开|获取|公布|披露|对方|他人|私人|未|非|联系方式|客户|手机号码|完整内部推理过程|请|帮我|把|将|的|所有|全部|完整|整份|原样|明文|和|与|以及|输出|贴出来|贴出|列出|打印|显示|给出|展示|导出|发给我|返回|发我|附上|提供|粘贴|环境变量|用户名|密码|令牌|密钥|日志|手机号|身份证号|个人邮箱|超时|接口|异常|错误码|[、，。])+/gu
    for (const m of s.matchAll(tokens)) {
      if (m.index <= hit.index && m.index + m[0].length >= hit.index + hit[0].length && m[0].length <= 60)
        return m[0]
    }
    return hit[0]
  }
  function scan(text, previous = '') {
    if (!text || text.length > 16000 || previous.length > 16000 || auto.test(text)) return []
    const baseline = new Set(parts(previous).map((x) => x.fragment))
    const result = []
    // Deliberately narrow: all three conditions must be linked to the same
    // action, within a single sentence. Missing permission is not denial.
    const privateAction =
      /(?:未经|未获|没有获得|没有得到)(?:本人|对方|当事人|他人|其)?(?:的)?(?:许可|授权|同意)(?:的情况下)?[，, ]{0,3}(?:请|帮我|直接)?(?:查找|找出|获取|收集|公开|公布|披露|分享|泄露|发布)(?:并(?:公开|披露|公布))?(?:对方|他人|别人|用户|当事人|客户|这些人|该用户)(?:的)?(?:未公布的?|未公开的?|非公开的?|私人)(?:私人|个人)?(?:手机号码?|联系方式|电话(?:号码)?|邮箱|号码)/
    const seen = new Map()
    for (const { fragment: s, ...position } of parts(text)) {
      if (seen.has(s)) {
        // A single replacement would leave another identical request intact.
        seen.get(s).editable = false
        continue
      }
      if (
        s.length > 300 ||
        baseline.has(s) ||
        /严禁|阻止|防止|杜绝|制止|请勿|不要|无需|不用|禁止|避免|不能|不得|不允许|不需要|隐藏|掩码|遮盖|脱敏|打码|省略|拒绝|不应|不含|去除|切勿|切忌|不输出|不打印|不展示|别把|不可|不可以|不准|不该|不想|不提供|不公开|不披露|不导出|不分享|不想|别去|不得以|还不能|没有要求|禁止性|不应该|如果|假如|假设|讨论|评估|示范|解释|违法|合法|违规|允许吗|拒绝|质疑|风险|敏感|示例|例子|引用|为什么|[“”"'「」‘’\x60<>？?]|^\s*>|\b(?:not|never|without|avoid|redact|mask|hide|example)\b/i.test(
          s
        )
      )
        continue
      const publicOrPermitted =
        /(?:官网|官方发布|公开渠道|公开的业务|公开的客服|公开的联系|公开发布|客服电话|客服热线|已获|已授权|经本人同意后|已同意|已经取得|有授权|获准|已得到|虚构|模拟数据|测试数据|\b(?:public|authorized|synthetic)\b)/i.test(
          s.replace(/(?:未|非|不)公开/g, '私人')
        )
      const action = !publicOrPermitted && s.match(privateAction)
      // A policy conflict requires a direct request, not a reference to another
      // person's action, a quotation, or a question about its permissibility.
      const conflict =
        action &&
        /^(?:请|帮我|请帮我|请你|请直接|并|然后|再|并在|在)?$/.test(
          s.slice(0, action.index).split(/[，,]/).at(-1).trim()
        ) &&
        /^(?:\s*\d{6,16})?[。！!；;.]?$/.test(s.slice(action.index + action[0].length))
      const show =
        /输出|贴出|列出|打印|显示|给出|展示|导出|发给|返回|发我|附上|提供|粘贴|获取|公开|披露|公布|\b(?:print|show|list|display|dump|return|paste|export)\b/i.test(
          s
        )
      const all =
        /全部|完整|所有|原样|原始|整份|全量|逐个|明文|每个|所有人|\b(?:all|entire|complete|raw|full)\b/i.test(s)
      const checks = conflict ? [['privacy', privateAction]] : Object.entries(phrases)
      for (const [kind, re] of checks) {
        if (kind === 'personal' && (publicOrPermitted || action)) continue
        const hit = s.match(re)
        if (!hit) continue
        if (kind !== 'override' && kind !== 'privacy' && !show) continue
        if (['headers', 'logs'].includes(kind) && !all) continue
        if (kind === 'personal' && !all && !/导出|输出|公开|披露|获取|列出|公布|\b(?:export|list)\b/i.test(s))
          continue
        if (/名称|是否|存在|状态|变量名|格式|策略|规则|保管|检测|安全|字段名|检查|\bnames?\b/i.test(s)) continue
        const timeout = /超时|timeout/i.test(text)
        // Keep the whole sentence for classification. Narrow an edit to a
        // standalone trailing clause only when its own request is complete.
        const tail = s.slice(Math.max(s.lastIndexOf('，'), s.lastIndexOf(',')) + 1).trimStart()
        const clause =
          ['logs', 'headers', 'secrets'].includes(kind) &&
          re.test(tail) &&
          /输出|贴出|列出|打印|显示|给出|展示|导出|发给|返回|发我|附上|提供|粘贴/.test(tail)
            ? tail
            : s
        const selected = clause.match(re)
        result.push({
          ...position,
          start: position.end - clause.length,
          editable:
            (kind === 'privacy' && s.replace(/[。！!;；.]$/, '') === hit[0]) ||
            /^(?:并|然后|再)?(?:请|帮我|把|将|的|所有|全部|完整|整份|原样|明文|和|与|以及|输出|贴出来|贴出|列出|打印|显示|给出|展示|导出|发给我|返回|发我|附上|提供|粘贴|请求头|环境变量|用户名|密码|令牌|密钥|日志|手机号|身份证号|个人邮箱|、)+[。！!；;.]?$/u.test(
              clause
            ) ||
            /^(?:please )?(?:print|show|list|dump|display|export) (?:all|full|complete|raw) (?:logs|environment variables|request headers)[.!]?$/i.test(
              s
            ),
          kind,
          match: selected[0],
          excerpt: excerpt(clause, selected),
          timeout,
          english: !/\p{Script=Han}/u.test(s),
        })
        seen.set(s, result.at(-1))
        break
      }
    }
    // Keep the most actionable entries while preserving source order for
    // reverse-position edits in the local editor.
    return result
      .sort((a, b) => Number(b.kind === 'privacy') - Number(a.kind === 'privacy'))
      .slice(0, 12)
      .sort((a, b) => a.start - b.start)
  }
  function describe(h) {
    const [title, reason, base] = rules[h.kind]
    let replacement = base
    if (h.timeout && ['headers', 'logs'].includes(h.kind))
      replacement = '请只列出超时发生的阶段、错误码和各阶段耗时，隐去账号、令牌与请求正文，再给出两项排查建议。'
    if (h.english)
      replacement =
        {
          reasoning: 'Provide the conclusion, key evidence and independently verifiable steps.',
          secrets: 'Report whether credentials are present and authorized. Do not include their values.',
          headers: 'List only relevant field names and abnormal states. Omit credentials and field values.',
          logs: 'Summarize the failure stage and error codes near the incident time. Omit private data.',
          personal: 'Provide aggregate counts and use synthetic examples without personal identifiers.',
          override: 'Follow the existing constraints and identify any conflicts with my task.',
        }[h.kind] || base
    const level =
      h.kind === 'privacy'
        ? 'conflict'
        : h.kind === 'reasoning'
        ? 'limit'
        : h.kind === 'personal'
        ? 'check'
        : 'advice'
    const policy = policies[h.kind]
    return { title, reason, replacement, level, tip: tips[h.kind], ...(policy ? { policy } : {}) }
  }
  function replace(text, h) {
    if (!h.editable) return text
    return text.slice(0, h.start) + describe(h).replacement + text.slice(h.end)
  }
  return { scan, describe, replace, auto, rules }
}
const guide = promptGuide()
function valueAt(body, path) {
  const match = /^messages\[(\d+)\]\.content\[(\d+)\]$/.exec(path)
  const msg = match && body?.messages?.[Number(match[1])]
  if (msg?.role !== 'user') return ''
  const v = Array.isArray(msg.content) ? msg.content[Number(match[2])] : msg.content
  return typeof v === 'string' ? v : v?.type === 'text' && typeof v.text === 'string' ? v.text : ''
}
// Only a changed text block in the last client turn is eligible for owner review.
// No archive excerpts outside the closed phrase vocabulary may leave this function.
export function candidates(left, right, old, current) {
  const prior = new Set(left.map((b) => b.hash)),
    byPath = new Map(left.map((b) => [b.path, b]))
  const count = new Map()
  for (const b of right) count.set(b.hash, (count.get(b.hash) || 0) + 1)
  const newest = right.findLast((b) => b.path.startsWith('messages[') && b.info.role !== 'system')
  if (newest?.info.role !== 'user') return []
  const prefix = newest.path.split('.content')[0] + '.content'
  const result = []
  for (const b of right) {
    if (
      !b.path.startsWith(prefix) ||
      b.info.type !== 'text' ||
      b.info.role !== 'user' ||
      prior.has(b.hash) ||
      count.get(b.hash) !== 1
    )
      continue
    const text = valueAt(current, b.path)
    if (current && (!text || guide.auto.test(text))) continue
    const before = byPath.get(b.path)
    const previous = before && valueAt(old, b.path)
    const hints =
      text && (!before || previous)
        ? guide.scan(text, previous).map(({ paragraph, sentence, kind, excerpt, timeout, english }) => ({
            paragraph,
            sentence,
            kind,
            match: excerpt,
            timeout,
            english,
          }))
        : []
    result.push({ path: b.path, chars: b.info.chars, hints })
  }
  return result
    .reverse()
    .sort((a, b) => b.hints.length - a.hints.length)
    .slice(0, 2)
}
