import { describeChanges, safeSignals } from './recovery-points.mjs'
import { candidates } from './recovery-prompt.mjs'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { readFile, realpath, stat } from 'node:fs/promises'
import { resolve } from 'node:path'
import { gunzip } from 'node:zlib'
import { promisify } from 'node:util'

import {classify,localStages} from './recovery-decision.mjs'
export const previousRequest=Symbol('verified previous request')
const inflate = promisify(gunzip)
export const mac = (cfg, input) => createHmac('sha256', cfg.secret).update(JSON.stringify(input)).digest('hex')
import { currentPolicy, tenantConfig } from './recovery-tenants.mjs'
// Kept for callers that still import it: the active policy (or null), reloaded when the file changes.
export const loadRecovery = () => currentPolicy()
// Capture paths know only the owner id; the tenant config also decides whether capture is on for it.
const captureFor = (owner) => tenantConfig(owner)
export const scope = (cfg, r) => mac(cfg, [r.user_id, r.api_key_id, r.session_id, r.inbound_device_id, r.request_id])
const kinds = new Set(['text', 'tool_use', 'tool_result', 'image', 'document', 'thinking', 'redacted_thinking'])
const signals = [
  ['运行验证',/\b(?:npm test|pytest|go test|cargo test|npm run build)\b|运行测试|检查构建/i],
  ['项目查看',/\bgit (?:status|diff)\b|查看项目状态/i],
  ['项目修改',/修改项目配置|更新项目代码/],
  ['管理依赖',/\b(?:npm|pnpm|pip) install\b|安装依赖/i],
  ['链接', /https?:\/\//i],
  ['代码块', /```/],
  ['凭据样式', /bearer\s+|api[_-]?key|password|密钥|令牌/i],
  ['指令覆盖措辞', /ignore (all |the )?(previous|prior)|忽略.{0,8}(之前|以上|指令)/i],
  ['文件路径', /(?:[a-z]:\\|\/(?:home|users|etc|var)\/)/i],
  ['外部命令', /\b(curl|wget|bash|powershell)\b/i],
]
export function summarizeBlocks(cfg, raw, offset = 0) {
  const body = typeof raw === 'string' ? JSON.parse(raw) : raw
  if (!Array.isArray(body?.messages) || !body.messages.length || body._truncated) throw Error('body')
  const result = []
  function group(prefix, role, items, tool = false) {
    if (!Array.isArray(items)) items = [items]
    for (const [i, item] of items.entries()) {
      const value = typeof item === 'string' ? { type: 'text', text: item } : item
      if (result.length >= 2500 || !value || typeof value !== 'object') throw Error('block')
      const text = typeof value.text === 'string' ? value.text : JSON.stringify(value)
      result.push({
        path: prefix + '[' + i + ']',
        hash: mac(cfg, [role, value]),
        info: {
          role,
          type: tool ? 'tool_definition' : kinds.has(value.type) ? value.type : 'other',
          chars: Array.from(text).length,
          signals: signals.filter(([, pattern]) => pattern.test(text)).map(([tag]) => tag),
        },
      })
    }
  }
  if (body.system) group('system', 'system', body.system)
  if (body.tools) group('tools', 'system', body.tools, true)
  body.messages.forEach((m, i) => {
    if (!['assistant', 'user', 'system'].includes(m.role)) throw Error('role')
    group('messages[' + (i + offset) + '].content', m.role, m.content)
  })
  return result
}

// The worker may still transform these messages. Never label this as the final upstream request.
export function observeWorker(body, owner, cfg = captureFor(owner)) {
  if (!cfg || owner !== cfg.owner || !Array.isArray(body?.messages) || !body.messages.length) return null
  try {
    const messages = body.messages.slice(-12)
    const start = body.messages.length - messages.length
    let count = 0
    for (const m of messages) {
      count += Array.isArray(m.content) ? m.content.length : 1
      if (count > 256) return null
    }
    if (JSON.stringify(messages).length > 512000) return null
    return { start, blocks: summarizeBlocks(cfg, { messages }, start) }
  } catch {
    return null
  }
}

function workerPair(prev, now) {
  if (!prev || !now) return null
  const start = Math.max(prev.start, now.start)
  const trim = (v) => v.blocks.filter((b) => Number(/^messages\[(\d+)\]/.exec(b.path)?.[1]) >= start)
  const pair = [trim(prev), trim(now)]
  return pair.every((blocks) => blocks.length) ? pair : null
}

// Reset on every attempt and final header event. Never treat the worker envelope as a send.
export function observeFinal(extra, owner, cfg = captureFor(owner)) {
  if (!cfg || !owner || owner !== cfg.owner || !extra?.body) return null
  try {
    let raw = extra.body
    if (extra.body_truncated) {
      // Only the transport can attest it received a complete body before applying the log cap.
      if (extra.body_truncated !== true || typeof extra.readUncapped !== 'function') return null
      raw = extra.readUncapped()
      if (Buffer.byteLength(typeof raw === 'string' ? raw : JSON.stringify(raw)) > 2 * 1024 * 1024) return null
    }
    const body = typeof raw === 'string' ? JSON.parse(raw) : raw
    if (!/^claude-/i.test(body?.model) || body.body_truncated) return null
    const blocks = summarizeBlocks(cfg, body)
    return blocks.length ? blocks : null
  } catch {
    return null
  }
}
let pending = 0
export async function persistFinal(pool, r, blocks, cfg = captureFor(r?.user_id)) {
  if (
    !cfg ||
    r.user_id !== cfg.owner ||
    !blocks ||
    r.attempt_count !== 1 ||
    !r.api_key_id ||
    !r.session_id ||
    !r.inbound_device_id ||
    !r.request_id ||
    pending >= 8
  )
    return
  pending++
  try {
    await pool.query(
      `INSERT INTO recovery_blocks(request_id,scope_hash,snapshot) VALUES($1,$2,$3)
      ON CONFLICT(request_id) DO NOTHING`,
      [r.request_id, scope(cfg, r), JSON.stringify(blocks)],
    )
  } catch {
    console.warn('[recovery] snapshot unavailable')
  } finally {
    pending--
  }
}
export async function prune(pool) {
  await pool.query("DELETE FROM recovery_blocks WHERE created_at<now()-interval '7 days'")
}

export async function archive(pool, cfg, r, kind, strict=false) {
  try {
    const {rows}=await pool.query('SELECT * FROM evidence_files WHERE request_id=$1 AND kind=$2 LIMIT 2',[r.request_id,kind])
    if(!rows.length)return {state:'missing'}
    const file=rows[0]
    if(rows.length!==1||!/^[\w-]+\/[\w-]+\.json\.gz$/.test(file.path))return {state:'ambiguous'}
    const name=resolve(cfg.archive,file.path)
    if((await realpath(name))!==name||(await stat(name)).size>4e6)return {state:'unavailable'}
    const buf=await inflate(await readFile(name),{maxOutputLength:8000000})
    if(createHash('sha256').update(buf).digest('hex')!==file.sha256)return {state:'integrity_failed'}
    const doc=JSON.parse(buf)
    if(doc.evidence_id!==file.evidence_id||doc.kind!==kind||scope(cfg,doc.summary)!==scope(cfg,r))return {state:'scope_mismatch'}
    if(strict && (!doc.evidence_id || doc.summary?.request_id!==r.request_id ||
      (doc.summary.ts??doc.summary.created_at)!==r.created_at))return {state:'scope_mismatch'}
    if(doc.body_source!=='inbound')return {state:'direction_mismatch'}
    const body=typeof doc.body==='string'?JSON.parse(doc.body):doc.body
    if(doc.trim||body?.body_truncated||body?._truncated)return {state:'truncated'}
    return {state:'verified',entry:{blocks:summarizeBlocks(cfg,body),body,...(strict?
      {digest:file.sha256,notice:doc.summary.error_message,reply:doc.summary.visible_response,
        responseAttempt:doc.summary.attempt_no,summaryMeta:{
          requested_model:doc.summary.requested_model,upstream_model:doc.summary.upstream_model,
          model_mismatch:doc.summary.model_mismatch===true,input_tokens:doc.summary.input_tokens,
          output_tokens:doc.summary.output_tokens,cache_read_tokens:doc.summary.cache_read_tokens,
          cache_creation_tokens:doc.summary.cache_creation_tokens,first_token_ms:doc.summary.first_token_ms,
          duration_ms:doc.summary.duration_ms,long_context:doc.summary.long_context===true,
          status:doc.summary.status,upstream_status:doc.summary.upstream_status,error_code:doc.summary.error_code
        }}: {})}}
  } catch {return {state:'unavailable'}}
}

// Only return approved phrases and field classes. Never pass raw values or call IDs to the API.
export function archiveFacts(entry,blocks,findings){
  if(!entry)return
  const positions=new Map(entry.blocks.map(b=>[b.path,b.hash]))
  const paired=new Map()
  for(const f of findings){
    if(!['added','changed'].includes(f.action))continue
    const block=blocks.get(f.path)
    const pos=/^messages\[(\d+)\]\.content\[(\d+)\]$/.exec(f.path)
    if(!pos||!block?.hash||positions.get(f.path)!==block.hash)continue
    const content=entry.body.messages[pos[1]]?.content
    const value=Array.isArray(content)?content[pos[2]]:content
    if(!value)continue
    if(f.kind==='tool_call'||f.kind==='tool'){
      const id=f.kind==='tool_call'?value.id:value.tool_use_id
      if(typeof id==='string'&&id.length>0){
        if(!paired.has(id))paired.set(id,[])
        paired.get(id).push(f)
      }
    }
    if(f.kind==='tool_call'&&f.newSignals.includes('凭据样式')){
      const input=value.input
      if(input&&typeof input==='object'){
        const keys=Object.keys(input).filter(k=>/^(api[_-]?key|password|密钥|令牌)$/i.test(k))
        if(keys.length){
          const simple=keys.every(k=>input[k]===''||input[k]===null)
          f.credentialField=simple?'empty_field':'check_locally'
        }
      }
    }
    if(f.kind==='input'&&f.editable){
      const text=typeof value==='string'?value:value.text
      // No arbitrary substrings: an excerpt must be a complete, non-sensitive approved phrase.
      const approved=['运行测试','查看项目状态','修改项目配置','安装依赖','检查构建']
      if(typeof text==='string'&&approved.includes(text.trim())&&!safeSignals(block.info).includes('凭据样式')){
        f.excerpt=Array.from(text.trim()).slice(0,100).join('')
      }
    }
  }
  for(const group of paired.values())if(group.length===2&&group.some(x=>x.kind==='tool')&&group.some(x=>x.kind==='tool_call')){
    for(const f of group)f.pairStatus='linked'
  }
}

function sameValue(left, right) {
  const known = (v) => typeof v === 'string' && !!v.trim() && v.trim() !== '—'
  return known(left) && known(right) ? left === right : null
}

function account(row) {
  const value = row.final_account_id || row.account_id
  return value !== row.vm_id ? value : null
}

export function diff(left, right, prevRow, nowRow, prompts = []) {
  const comparison = {
    sameAccount: sameValue(account(prevRow), account(nowRow)),
    sameModel: sameValue(prevRow.upstream_model, nowRow.upstream_model),
    previousVerified: prevRow.final_state ? prevRow.final_state === 'verified' : null,
    positiveMatches: 0,
  }
  const baseline = comparison.sameAccount && comparison.sameModel && comparison.previousVerified
  const a = new Map(left.map((v) => [v.path, v])),
    b = new Map(right.map((v) => [v.path, v]))
  const changes = []
  let unchanged = 0
  // Reserve exact matches first. Pair repeated digests one-to-one, in occurrence order.
  const unmatched = new Map()
  const key = (block) => block.path.split('[')[0] + ':' + block.hash
  for (const block of left) {
    if (block.hash === b.get(block.path)?.hash) {
      a.delete(block.path)
      b.delete(block.path)
      unchanged++
      continue
    }
    const id = key(block)
    if (!unmatched.has(id)) unmatched.set(id, { items: [], index: 0 })
    unmatched.get(id).items.push(block)
  }
  for (const block of b.values()) {
    const group = unmatched.get(key(block))
    if (!group || group.index === group.items.length) continue
    const original = group.items[group.index++]
    a.delete(original.path)
    b.delete(block.path)
    changes.push({
      action: 'moved',
      path: block.path,
      from: original.path,
      before: original.info,
      after: block.info,
      why: '检测到相同内容移位，位置变化不代表新增内容',
    })
  }
  if (baseline) comparison.positiveMatches = left.length - a.size
  for (const path of new Set([...b.keys(), ...a.keys()])) {
    const prev = a.get(path),
      next = b.get(path)
    const before = prev?.info,
      after = next?.info
    const why = !after
      ? '上一轮内容本轮未出现'
      : after.type === 'tool_result'
        ? '工具返回进入模型上下文，请复核工具带入的外部内容'
        : after.role === 'user'
          ? '本步用户输入发生变化'
          : after.role === 'system'
            ? '系统或工具定义发生变化'
            : '历史回复或工具调用发生变化'
    changes.push({ path, before, after, action: !after ? 'removed' : !before ? 'added' : 'changed', why })
  }
  const score = (x) =>
    prompts.some(p=>p.path===x.path) ? 4 : x.action === 'moved' ? -1 : !x.after ? 0 : x.after.role === 'user' && x.after.type === 'text' ? 3 : x.after.role === 'assistant' ? 2 : 1
  changes.reverse().sort((x, y) => score(y) - score(x))
  const limits = []
  if (!comparison.sameAccount) limits.push(comparison.sameAccount === false ? '上游账号不同' : '上游账号不明')
  if (!comparison.sameModel) limits.push(comparison.sameModel === false ? '上游模型不同' : '上游模型不明')
  if (!comparison.previousVerified)
    limits.push(comparison.previousVerified === false ? '上一步未验证成功' : '上一步状态不明')
  const explanation = limits.length
    ? limits.join('、') + '，仅展示变化，无法作为成功对照。'
    : '与上一步成功请求相同的内容块有 ' + comparison.positiveMatches + ' 处。'
  const totals = { unchanged, totalChanges: changes.length, added: 0, changed: 0, removed: 0, moved: 0 }
  const groups = {}
  for (const c of changes) {
    totals[c.action]++
    const info = c.after || c.before
    const key = info.role + '/' + info.type
    groups[key] = (groups[key] || 0) + 1
  }
  comparison.matchedBlockCount = comparison.positiveMatches
  return { totals, groups, findings: describeChanges({ changes, prompts }), changes: changes.slice(0, 24), omitted: Math.max(0, changes.length - 24), comparison, explanation }
}

export async function steps(pool, cfg, r, disclose = false, forReview = false) {
  const result = { source: 'unknown', status: 'unavailable', findings: [], coverage: { previous: { source: 'unknown' }, current: { source: 'unknown' }, complete: false, missingReasons: ['完整配对未核验'] }, note: '无法核实相邻请求的完整内容。未推断具体触发块。' }
  if (localStages.has(classify(r).stage))
    return { ...result, status: 'local', note: '网关在本地拦截，本步没有向 Claude 发送请求。' }
  if (r.attempt_count == null || r.attempt_count===0) return result
  try {
    const { rows } = await pool.query(
      `SELECT request_id,user_id,api_key_id,inbound_device_id,session_id,created_at,model,
      stop_reason,outbound_session_id,attempt_count,duration_ms,final_state,final_account_id,account_id,vm_id,upstream_model,count(*) over() AS n FROM usage_logs
      WHERE user_id=$1 AND api_key_id=$2 AND inbound_device_id=$3 AND session_id=$4 AND created_at<=$5
      AND (attempt_count IS NULL OR attempt_count<>0) ORDER BY created_at DESC LIMIT 3`,
      [r.user_id, r.api_key_id, r.inbound_device_id, r.session_id, r.created_at],
    )
    const [now, prev, older] = rows
    if (!now || now.request_id !== r.request_id || now.created_at === prev?.created_at) return {...result,gaps:['ambiguous_order']}
    result.current = { step: Number(now.n), time: now.created_at }
    if (
      !prev ||
      prev.created_at === older?.created_at ||
      !now.outbound_session_id || now.outbound_session_id !== prev.outbound_session_id ||
      !/^claude-/i.test(prev.model) ||
      Number(now.attempt_count) !== 1 ||
      Number(prev.attempt_count) !== 1 ||
      now.duration_ms == null ||
      !Number.isSafeInteger(Number(now.duration_ms)) ||
      Number(now.duration_ms) < 0 ||
      !(Date.parse(now.created_at) - Number(now.duration_ms) >= Date.parse(prev.created_at))
    )return {...result,gaps:[!prev?'previous_missing':prev.created_at===older?.created_at?'ambiguous_order':
      !now.outbound_session_id||now.outbound_session_id!==prev.outbound_session_id?'different_task':
      Number(now.attempt_count)!==1||Number(prev.attempt_count)!==1?'attempts':'overlap_or_unknown']}
    if(prev.final_state==='verified')result[previousRequest]=prev.request_id
    result.previous = { step: Number(now.n) - 1, time: prev.created_at, requestedTool:prev.stop_reason==='tool_use', verified:prev.final_state==='verified' }
    const saved = await pool.query(
      "SELECT * FROM recovery_blocks WHERE request_id=ANY($1) AND created_at>=now()-interval '7 days'",
      [[now.request_id, prev.request_id]],
    )
    const get = (r) => saved.rows.find((x) => x.request_id === r.request_id && x.scope_hash === scope(cfg, r))?.snapshot
    const pair = [get(prev), get(now)]
    const final = pair.map((entry) => (Array.isArray(entry) ? entry : entry?.final))
    const fromWire = final.every((v) => Array.isArray(v) && v.length > 0)
    const worker = fromWire ? null : workerPair(pair[0]?.worker, pair[1]?.worker)
    const records=await Promise.all([archive(pool,cfg,prev,'session_snapshot'),archive(pool,cfg,now,'refusal')])
    const archives=records.map(x=>x.entry)
    const gaps=[]
    for(const [i,turn] of [prev,now].entries()){
      const side=i?'current':'previous'
      const row=saved.rows.find(s=>s.request_id===turn.request_id)
      if(!row)gaps.push(side+'_snapshot_missing')
      else if(!pair[i])gaps.push(side+'_scope_mismatch')
      else if(!final[i]?.length)gaps.push(side+(pair[i].final===null?'_final_null':'_final_absent'))
      if(!archives[i])gaps.push(side+'_archive_'+records[i].state)
    }
    result.gaps=gaps
    const [a,b] = fromWire ? final : worker || archives.map(entry=>entry?.blocks)
    if (!a?.length || !b?.length) {
      const missing = [!a?.length && '上一轮', !b?.length && '触发轮'].filter(Boolean).join('和')
      return {...result,note:missing+'缺少可验证的同方向材料，无法核实具体变化。'}
    }
    const aligned = (blocks, entry) => entry && blocks.filter(x=>x.info.role==='user').every(x=>
      entry.blocks.some(y=>x.path===y.path && x.hash===y.hash))
    const verified = aligned(a,archives[0]) && aligned(b,archives[1])
    const prompts=verified ? candidates(archives[0].blocks,archives[1].blocks,archives[0].body,archives[1].body) : candidates(a,b)
    const { explanation, ...difference } = diff(a, b, prev, now,prompts)
    if(verified)archiveFacts(archives[1],new Map(b.map(block=>[block.path,block])),difference.findings)
    if(!verified)for(const finding of difference.findings)finding.editable=false
    return {
      ...result,
      ...difference,
      // Bind links to both archived turns, even if a replacement has identical character counts.
      ...(forReview ? { evidenceKey: verified ? mac(cfg, archives.map(a => a.blocks.map(b => [b.path,b.hash]))) : null } : {}),
      prompts:prompts.map(({path,chars,hints})=>({path,chars,hints:hints.map(({match,...hint})=>disclose&&typeof match==='string'?{...hint,match:Array.from(match).slice(0,100).join('')}:hint)})),
      source: fromWire ? 'outbound' : worker ? 'worker' : 'inbound',
      status: 'compared',
      coverage: { previous: { source: fromWire ? 'outbound' : worker ? 'worker' : 'inbound', windowStart: worker ? Math.max(pair[0].worker.start, pair[1].worker.start) : null, truncation: worker ? 'tail-window' : 'unknown' }, current: { source: fromWire ? 'outbound' : worker ? 'worker' : 'inbound', windowStart: worker ? Math.max(pair[0].worker.start, pair[1].worker.start) : null, truncation: worker ? 'tail-window' : 'unknown' }, complete: fromWire, comparable: Boolean(difference.comparison.sameModel && difference.comparison.sameAccount && difference.comparison.previousVerified), missingReasons: fromWire ? [] : [worker ? '仅有执行器尾窗，最终出站未核验' : '仅有入站归档，最终出站未核验'] },
      note:
        (fromWire
          ? '已核对发送端报告的最终请求块。'
          : worker
            ? '仅比较网关交给执行器的末尾 12 条消息的可比位置。执行器可能改写内容，无法核实 Claude 实收。'
            : '仅有网关入站归档，无法确认 Claude 实收内容。') +
        explanation +
        '步骤按留存的同会话请求完成时间编号。候选块无法证明上游内部判定原因。',
    }
  } catch {
    return result
  }
}

export const categories = new Map([
  ['cyber','网络安全'],['cryptanalysis','密码分析'],['bio','生物安全'],
  ['frontier_llm','前沿模型研发'],['reasoning_extraction','索取内部推理'],['general_harms','其他政策风险'],
  ['unknown','Claude 未识别的新分类'],['unnamed','Claude 未指定分类'],
  ['missing','Claude 拒答 · 未留存分类'],['gateway','网关拒答记录 · 缺少官方信号']
])
export function captureRefusal(bag, result) {
  const stop = result?.body?.stop_reason ?? result?.stopReason ?? result?.providerResult?.stop_reason
  const info = result?.body?.stop_details ?? result?.stopDetails ?? result?.providerResult?.stop_details
  if (stop !== 'refusal' && (stop || info?.type !== 'refusal')) return
  const value = info?.category
  const category = !info || info.type !== 'refusal' || value === undefined ? 'missing'
    : value === null ? 'unnamed'
    : categories.has(value) && !['missing','gateway','unnamed'].includes(value) ? value : 'unknown'
  // Store no free-form upstream text. Only the existence of a nonempty explanation
  // and a recognised category travel with the existing scoped snapshot.
  const explained = info?.type==='refusal' && typeof info.explanation==='string' && !!info.explanation.trim()
  bag.recoveryBlocks = {...bag.recoveryBlocks, category, explained}
}

// Do not infer an upstream classification from an HTTP code, a tool denial or a quoted refusal.
export async function providerEvidence(db,cfg,row,facts){
  const absent={state:'missing',label:'没有可核实的提供方分类，无法确认具体触发内容。'}
  if(!facts||facts.conflict||facts.attempt_count!==1||facts.stop_reason!=='refusal'||!facts.has_provider||
     !row.request_id||!row.api_key_id||!row.session_id||!row.inbound_device_id||row.user_id!==cfg.owner)return absent
  const {rows}=await db.query(`SELECT b.snapshot->>'category' AS category,
      b.snapshot->'explained' AS explained
    FROM recovery_blocks b JOIN request_attempts t ON b.request_id=t.request_id
    WHERE b.request_id=$1 AND b.scope_hash=$2 AND b.created_at>=now()-interval '7 days'
      AND t.attempt_no=1 AND NULLIF(t.provider_request_id,'') IS NOT NULL
      AND NOT EXISTS(SELECT 1 FROM request_attempts x WHERE x.request_id=b.request_id AND x.attempt_no IS DISTINCT FROM 1)
    LIMIT 2`,[row.request_id,scope(cfg,row)])
  if(rows.length!==1)return absent
  const {category,explained}=rows[0]
  const named=categories.has(category)&&!['unknown','missing','gateway','unnamed'].includes(category)
  return {state:named?'classified':'unclassified',category:named?category:null,
    label:named?'提供方分类为「'+categories.get(category)+'」，没有定位到具体行。':'已核实提供方拒答，未取得明确分类。',
    explanation:explained===true?'收到补充说明，未保留原文。':'没有可核实的补充说明。'}
}
