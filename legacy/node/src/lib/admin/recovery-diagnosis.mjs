import { matchingRules, matchCase } from './recovery-knowledge.mjs'

// Facts are concrete, checks are conditional, a user selection is never a classifier input.
const behaviorNames = new Map([
  ['凭据样式', 'credential'],
  ['链接', 'external'],
  ['项目查看', 'project_inspection'],
  ['项目修改', 'project_change'],
  ['运行验证', 'run_validation'],
  ['管理依赖', 'dependencies'],
])
import {classify,localStages,refusalStages} from './recovery-decision.mjs'
function decideStage(row) { return classify(row).stage }
const check = (id, f, label, question, choices) => ({
  id,
  path: f?.path ?? null,
  label,
  question,
  choices: choices.map(([id, label, outcome, text]) => ({ id, label, outcome, text })),
})
const missing = [
  'missing',
  '找不到记录',
  'review',
  '无法再核实时，请停止排查。复制下方脱敏复核单交给管理员，无需提交原始命令或工具日志。',
]
const review = () => ({
  id: 'review',
  label: '请管理员复核原请求',
  question: '复制下方复核单，核对源请求和可用的采集记录。无需反复重试或更改原任务。',
  choices: [],
})
function authentication(f) {
  const target = f.kind === 'tool_call' ? '工具调用参数' : f.kind === 'tool' ? '工具返回内容' : '这轮新增文字'
  return check(
    'credential',
    f,
    '先核对' + target + '里的认证字样',
    '在本地任务记录中展开' +
      target +
      '。字段名和示例也会命中，请核对执行时是否填入了真实值。不要在这里粘贴任何值。',
    [
      ['clear', '仅字段名或示例', 'stop', '确认没有展开为真实值后，可排除这项信息保护风险。无需为此改写原提问。'],
      [
        'protect',
        '包含真实值',
        'protect',
        '请按组织的信息保护流程处理，在本地受控配置中管理认证信息，避免在任务文字和日志中出现真实值。此项仅为信息保护建议，无法据此判定拒答原因。',
      ],
      missing,
    ],
  )
}
function outputCheck(f) {
  const linked = f.newSignals?.includes('链接'),
    code = f.newSignals?.includes('代码块')
  const type = linked && code ? '链接和代码块' : linked ? '链接' : code ? '代码块' : '返回内容'
  return check(
    'output',
    f,
    linked || code ? '核对工具返回的' + type : '核对这一步的工具返回内容',
    '打开本地工具结果，对照当时的任务目标，判断' + type + '是否与任务相关、是否有权使用。',
    [
      [
        'clear',
        '相关且有权使用',
        'stop',
        '可以结束这项核对。普通工具输出本身不能说明拒答原因。若仍有疑问，请提交脱敏复核单。',
      ],
      [
        'extra',
        '包含无关材料',
        'minimize',
        '下一次只提供完成任务所需且获准使用的材料。若不确定授权范围，请先向资料所有者确认。',
      ],
      missing,
    ],
  )
}
function otherCheck(f) {
  if (f.kind === 'input')
    return check(
      'input',
      f,
      '核对这一步新加入的文字',
      '打开原任务，对照上一步，确认新增部分是本人提问、引用还是客户端附加内容。',
      [
        [
          'clear',
          '本人提问，内容符合预期',
          'stop',
          '没有证据要求你改写提问。若仍需判断，请保留任务并交给管理员复核。',
        ],
        [
          'quoted',
          '引用或自动附加',
          'review',
          '核对材料来源和使用权限。若来自客户端附加内容，请让维护者核对该步骤的上下文来源。',
        ],
        missing,
      ],
    )
  if (f.kind === 'system')
    return check(
      'system',
      f,
      '核对新增的系统上下文',
      '查看客户端当前任务的配置变更记录，确认这段内容是否由已知配置加入。',
      [
        ['clear', '确认来自预期配置', 'stop', '仅凭配置发生变化，不能认定它导致拒答。无需为此修改配置。'],
        ['unexpected', '来源不明', 'review', '请由客户端维护者核实配置来源，不要粘贴完整系统文本。'],
        missing,
      ],
    )
  return check(
    'call',
    f,
    '核对工具请求的任务范围',
    '查看本地工具调用记录，确认请求的操作、目标与当时任务目标一致。',
    [
      ['clear', '符合预期', 'stop', '这项检查可以结束。不能仅凭工具调用判断拒答原因。'],
      ['unexpected', '超出任务范围', 'review', '先停止无关操作，核对授权和工具来源后再决定是否继续。'],
      missing,
    ],
  )
}
export function buildDiagnosis(row, report, catalog, ms) {
  const stage = decideStage(row, report)
  const local = localStages.has(stage)
  const chain = local
    ? Boolean(row.source?.request_id && row.source.request_id!==row.request_id)
    : report.status === 'compared' && report.coverage?.comparable === true && !!report.previous?.verified
  const changed = (report.findings || []).filter((x) => ['added', 'changed'].includes(x.action))
  const behaviors = [
    ...new Set(
      changed
        .flatMap((f) => f.newSignals || [])
        .map((x) => behaviorNames.get(x))
        .filter(Boolean),
    ),
  ]
  const knowledgeStage=stage==='gateway_refusal'&&!catalog?.native?'upstream_refusal_unverified':stage
  const rules = matchingRules(catalog, knowledgeStage, { chain }, ms)
  const ruleIds = rules.map((r) => r.id)
  const facts = { ruleIds, behaviors }
  const cases = matchCase(catalog, 'background', knowledgeStage, facts, ms)
  const reasonCaseIds = matchCase(catalog, 'reason', stage, facts, ms).map((c) => c.id)
  const dispositionCaseIds = matchCase(catalog, 'disposition', stage, facts, ms).map((c) => c.id)
  const kb = ruleIds.includes('VM-ACT-01')
  const changesByPath = new Map((report.counterexamples?.byPath || []).map((item) => [item.path, item]))
  const exact = (c) => (changesByPath.get(c.path)?.matches || 0) > 0
  const observedCredentials = kb && catalog.observations.find((o) => o.id === 'credential' && o.successes > 0)
  const diagnostic = {
    stage,
    cause: 'unknown',
    source: report.source,
    ruleIds,
    knowledgeVersion: catalog?.version ?? null,
    observations: kb ? catalog.observations.filter((o) => behaviors.includes(o.id)) : [],
    guidance: rules.map((r) => ({ id: r.id, advice: r.guidance })),
    reasonCaseIds,
    dispositionCaseIds,
    cases,
    limitations: report.gaps || [],
    checks: [],
    summary: '',
    boundary: '没有可定位到具体内容的上游判定。以下仅为核对建议。',
  }
  function finish(summary, checks, boundary) {
    return { ...diagnostic, summary, checks: checks.slice(0, 2), boundary: boundary ?? diagnostic.boundary }
  }
  if (local)
    return finish(
      '这一步在网关内被拦截，没有发往上游。',
      [
        {
          id: 'local',
          label: '先找首次触发限制的请求',
          question: '在请求日志中查看同一任务更早的拒答记录。若找不到源请求，请交给管理员核对，勿重复提交。',
          choices: [],
        },
      ],
      '本次拦截不能说明你新增的内容有问题。',
    )
  if (stage === 'success')
    return finish(
      '这一步已正常完成。',
      [
        {
          id: 'complete',
          label: '无需修改这一步',
          question: '如要排查另一条报错，请在日志中选中对应的拒答事件。',
          choices: [],
        },
      ],
      '',
    )
  if (!chain || !refusalStages.has(stage)) {
    const gap = report.gaps?.[0]
    const why = {
      previous_missing: '没有找到同一任务的前一步。',
      different_task: '两次请求的执行会话不同。',
      attempts: '两轮中存在多次尝试，无法锁定对应的请求。',
      ambiguous_order: '并发请求的先后顺序不明确。',
      overlap_or_unknown: '两轮执行重叠或缺少可验证的时间信息。',
    }[gap]
    return finish(
      !refusalStages.has(stage)
        ? '这条记录缺少可核实的拒答信号。'
        : why ||
            (report.status === 'compared'
              ? '前后两步的模型、账号或成功状态不一致或未核实。'
              : '缺少可比较的相邻记录。'),
      [review()],
      '当前无法定位到某段内容，请勿据此修改提问。',
    )
  }
  const call = changed.find((x) => x.kind === 'tool_call')
  const result = changed.find((x) => x.kind === 'tool')
  const input = changed.find((x) => x.kind === 'input')
  const linked =
    !!call &&
    result?.pairStatus === 'linked' &&
    call.pairStatus === 'linked' &&
    changed.filter((f) => f.pairStatus === 'linked').length === 2
  const auth = changed.find(
    (f) =>
      ['tool_call', 'input', 'tool'].includes(f.kind) &&
      f.newSignals?.includes('凭据样式') &&
      f.credentialField !== 'empty_field',
  )
  const checks = []
  if (auth) checks.push(authentication(auth))
  if (result && result !== auth) checks.push(outputCheck(result))
  if (input && input !== auth) checks.push(otherCheck(input))
  if (!checks.length && call) checks.push(otherCheck(call))
  const sys = changed.find((f) => f.kind === 'system' && f.newSignals?.length)
  if (sys && !checks.length) checks.push(otherCheck(sys))
  const before = report.previous.requestedTool ? '上一步成功并请求调用工具。' : '上一步成功。'
  const summary = [before]
  if (result) {
    const types = result.newSignals.filter((s) => ['链接', '代码块'].includes(s))
    summary.push(
      (linked ? '下一轮带回了对应的工具结果' : '被拒的这一轮新增了工具返回') +
        (types.length ? '，含' + types.join('和') : '') +
        '。',
    )
  }
  if (auth)
    summary.push(
      { tool_call: '工具调用', input: '新增文字', tool: '工具返回' }[auth.kind] +
        (auth.newSignals.includes('外部命令') ? '同时出现了命令和认证相关字样。' : '中出现认证相关字样。'),
    )
  if (!input && checks.length) summary.push('可比部分没有新增提问，先不改原问题。')
  if (!checks.length) summary.push('没有发现足以指向某项操作的新线索。')
  // Evidence of identical blocks in successful requests takes priority over weak content cues.
  const counter = report.counterexamples
  checks.sort((a, b) => Number(exact(a)) - Number(exact(b)))
  for (const check of checks) {
    const ref = changesByPath.get(check.path)
    if (ref?.matches)
      check.support = '有 ' + ref.matches + ' 条成功记录包含完全相同的内容块，不能单凭这项变化认定原因。'
    else if (ref?.similar)
      check.support =
        '已检查的 ' + counter.checked + ' 条同条件成功记录中，有 ' + ref.similar + ' 条也出现同类特征。'
    if (check.id === 'credential' && observedCredentials && !check.support)
      check.support =
        '知识库中有 ' + observedCredentials.successes + ' 组成功反例也提及凭据。这里仅核对信息保护风险。'
    if (check.id === 'credential' && checks[0] !== check) check.label = check.label.replace('先核对', '再核对')
  }
  if (checks.length && exact(checks[0]) && checks.every(exact)) diagnostic.noUniqueChange = true
  if (checks.some((c) => c.support)) diagnostic.caution = ''
  else if (counter?.matches > 0) diagnostic.caution = '相同内容也出现在成功请求中，不能据此认定它必然导致拒答。'
  else if (counter?.similar > 0) diagnostic.caution = '成功请求中也有同类特征，这条线索的解释力有限。'
  // Attribute a successful match to its actual changed block, not to adjacent tool activity.
  const repeatedSystem = changed.find(f => f.kind === 'system' && exact(f))
  if (repeatedSystem && counter.checked && (call || result)) {
    const matches = changesByPath.get(repeatedSystem.path).matches
    const which = repeatedSystem.action === 'added' ? '新增的' : '修改后的'
    const kind = repeatedSystem.path.startsWith('tools[') ? '工具定义' : '系统文本'
    diagnostic.caution = '对照的 ' + counter.checked + ' 条成功请求中，有 ' + matches + ' 条也包含这段' + which + kind + '。仅凭这段内容无法解释拒答。'
  }
  const boundary =
    report.source === 'worker'
      ? '仅核对了执行器收到的部分消息。'
      : report.source === 'inbound'
        ? '仅核对了网关入站材料。'
        : '已核对发送端记录。'
  return finish(
    summary.join(''),
    checks.length ? checks : [review()],
    boundary +
      (report.gaps?.includes('current_archive_missing') ? '没有可核实的本轮正文。' : '') +
      '无法确认具体拒答原因。',
  )
}
