import {nativeFields,nativeJoins} from './recovery-native-evidence.mjs'
import {classify,refusalStages} from './recovery-decision.mjs'
import {safeSignals} from './recovery-points.mjs'
import { mac, scope, categories, steps } from './recovery-evidence.mjs'
import { pointCandidates, analyzePoints } from './recovery-points.mjs'

// JSONB reorders object keys. Sign the canonical tuple instead of the object serialization.
const revision = 'editable-policy-20261208-v1'
const sign = (cfg, hash, category, d) =>
  mac(cfg, [
    revision,
    hash,
    category,
    d.signatureKey,
    d.skipped,
    d.clear,
    d.items.map((x) => [x.index, x.code, x.title, x.level]),
  ])
function cached(cfg, hash, category, saved) {
  const d = saved?.data
  if (!Array.isArray(d?.items) || d.items.length > 12 || !d.items.every((x) => Number.isInteger(x?.index)))
    return null
  return saved.signature === sign(cfg, hash, category, d) ? d : null
}
const week = 7 * 86400000
let running = false,
  next = 0
async function events(pool, cfg, list, now) {
  if (!list.length) return []
  const { rows } = await pool.query(
    `
    SELECT u.request_id,u.user_id,u.api_key_id,u.inbound_device_id,u.session_id,u.created_at,
           u.model,${nativeFields},b.scope_hash,b.snapshot->>'category' category,
           b.snapshot->'points' points
    FROM usage_logs u ${nativeJoins} LEFT JOIN recovery_blocks b ON b.request_id=u.request_id
      AND b.created_at >= now()-interval '7 days'
    WHERE u.user_id=$1 AND u.created_at BETWEEN $2 AND $3 AND u.model ILIKE 'claude-%'
      AND u.attempt_count>0 AND u.request_id<>'' AND u.session_id<>''
      AND (u.inbound_device_id,u.api_key_id) IN (SELECT * FROM unnest($4::text[],$5::text[]))
      AND (u.stop_reason='refusal' OR u.error_code='content_filter_refusal'
           OR u.request_id=ANY($6::text[]) OR b.snapshot ? 'category'
           OR det.fields->>'risk_bucket' IN ('policy','policy_suspect') OR lk.reason LIKE 'upstream:%'
           OR ad.fields->>'risk_bucket' IN ('policy','policy_suspect'))
    ORDER BY u.created_at DESC,u.request_id LIMIT 101`,
    [
      cfg.owner,
      new Date(now - week).toISOString(),
      new Date(now).toISOString(),
      list.map((x) => x.r.inbound_device_id),
      list.map((x) => x.r.api_key_id),
      list.filter((x) => x.r.reason?.startsWith('upstream:')).map((x) => x.r.request_id),
    ]
  )
  const unique = new Map()
  for (const r of rows) {
    const stage=classify(r).stage
    if (unique.has(r.request_id)||!refusalStages.has(stage)) continue
    const device = list.find(
      (x) => x.r.inbound_device_id === r.inbound_device_id && x.r.api_key_id === r.api_key_id
    )
    if (!device || r.user_id !== cfg.owner) continue
    const hash = scope(cfg, r)
    const verified = r.scope_hash === hash
    const category =
      stage==='upstream_refusal' ? verified && categories.has(r.category) ? r.category : 'missing' : 'gateway'
    const saved = verified && r.points
    const points = cached(cfg, hash, category, saved)
    unique.set(r.request_id, { r, category, points, hash, device: device.view.ref.slice(-8) })
  }
  return [...unique.values()]
}
function link(cfg, e, code) {
  return mac(cfg, [revision, e.hash, e.category, e.points.signatureKey, code])
}
async function evidence(pool, cfg, e, disclose = false) {
  const report = await steps(pool, cfg, e.r, disclose, true)
  const options = report.evidenceKey ? pointCandidates(report) : []
  return {
    report,
    options,
    signatureKey: mac(cfg, [revision, e.hash, report.source, report.evidenceKey, options]),
  }
}
async function save(pool, cfg, e, data) {
  const points = { data, signature: sign(cfg, e.hash, e.category, data) }
  const result = await pool.query(
    `
    INSERT INTO recovery_blocks(request_id,scope_hash,snapshot)
    VALUES($1,$2,jsonb_build_object('points',$3::jsonb))
    ON CONFLICT(request_id) DO UPDATE SET snapshot=
      (CASE WHEN jsonb_typeof(recovery_blocks.snapshot)='array'
       THEN jsonb_build_object('final',recovery_blocks.snapshot) ELSE recovery_blocks.snapshot END)
      || EXCLUDED.snapshot
    WHERE recovery_blocks.scope_hash=$2 AND recovery_blocks.created_at>=now()-interval '7 days'`,
    [e.r.request_id, e.hash, JSON.stringify(points)]
  )
  if (result.rowCount === 1) e.points = data
}
async function review(pool, cfg, entries, analyze) {
  if (running || Date.now() < next) return 'busy'
  running = true
  try {
    const batch = []
    for (const e of entries.filter((x) => !x.points).slice(0, 8)) {
      const { report, options, signatureKey } = await evidence(pool, cfg, e)
      if (!options.length) {
        const clear = !!report.evidenceKey && report.prompts.some((p) => p.hints.length === 0)
        await save(pool, cfg, e, { signatureKey, skipped: !clear, clear, items: [] })
      } else batch.push({ e, options, signatureKey })
    }
    if (!batch.length) return 'empty'
    next = Date.now() + 30000
    const ids = await analyze(
      cfg,
      batch.map((x) => x.options)
    )
    for (const [i, { e, options, signatureKey }] of batch.entries()) {
      const items = ids[i].map((index) => ({
        index,
        code: options[index].code,
        title: options[index].title,
        level: options[index].level,
      }))
      await save(pool, cfg, e, { signatureKey, skipped: false, clear: false, items })
    }
    return 'ok'
  } catch {
    return 'unavailable'
  } finally {
    running = false
  }
}
function summarize(cfg, entries, eventLink) {
  const groups = new Map()
  let reviewed = 0,
    clear = 0,
    skipped = 0
  for (const e of entries) {
    const category = e.category
    if (!groups.has(category))
      groups.set(category, {
        category,
        label: categories.get(category),
        count: 0,
        reviewed: 0,
        skipped: 0,
        clear: 0,
        points: new Map(),
      })
    const g = groups.get(category)
    g.count++
    if(eventLink)(g.eventRefs??=[]).push(eventLink(e.r.request_id))
    if (!e.points) continue
    if (e.points.skipped) {
      g.skipped++
      skipped++
      continue
    }
    if (e.points.clear) {
      g.clear++
      clear++
      continue
    }
    reviewed++
    g.reviewed++
    for (const { code, title, level } of e.points.items) {
      if (!g.points.has(code)) g.points.set(code, { title, level, count: 0, refs: [] })
      const p = g.points.get(code),
        ref = link(cfg, e, code)
      if (!p.refs.includes(ref)) {
        p.count++
        if(eventLink)(p.eventRefs??=[]).push(g.eventRefs.at(-1))
        p.refs.push(ref)
      }
    }
  }
  const sorted = (m) =>
    [...m.values()].sort(
      (a, b) => b.count - a.count || (a.title || a.label).localeCompare(b.title || b.label, 'zh')
    )
  return {
    total: entries.length,
    reviewed,
    skipped,
    clear,
    pending: entries.length - reviewed - skipped - clear,
    groups: sorted(groups).map((g) => ({ ...g, points: sorted(g.points) })),
  }
}
export async function refusalDetails(pool, cfg, list, body, now, analyze = analyzePoints, eventLink) {
  const rows = await events(pool, cfg, list, now),
    entries = rows.slice(0, 100)
  if (body.action === 'refusal_block') {
    for (const e of entries) {
      const hits = e.points?.items.filter((x) => link(cfg, e, x.code) === body.ref)
      if (!hits?.length) continue
      const { options, report, signatureKey } = await evidence(pool, cfg, e, true)
      if (signatureKey !== e.points.signatureKey || hits.some((x) => options[x.index]?.code !== x.code)) {
        // Discard only the obsolete derived index. A concurrent review may already have refreshed it.
        await pool.query(
          `UPDATE recovery_blocks SET snapshot=snapshot-'points'
           WHERE request_id=$1 AND scope_hash=$2 AND snapshot->'points'->>'signature'=$3`,
          [e.r.request_id, e.hash, sign(cfg, e.hash, e.category, e.points)],
        )
        return null
      }
      const blocks = hits.map(({ index }) => {
        const o = options[index]
        const hint = report.prompts
          .find((p) => p.path === o.path)
          ?.hints.find((h) => h.kind === o.code && h.sentence === o.sentence && h.paragraph === o.paragraph)
        return { ...o, match: hint?.match }
      })
      return {
        blocks,
        title: hits[0].title,
        at: e.r.created_at,
        device: e.device,
        step: report.current.step,
        source: report.source,
      }
    }
    return null
  }
  const state = body.action === 'refusal_review' ? await review(pool, cfg, entries, analyze) : undefined
  return { ...summarize(cfg, entries, eventLink), limited: rows.length > 100, state }
}


// Retention counts and per-page evidence have different denominators.
export async function historyCounts(pool,owner,keys,until,makeRef) {
  const {rows}=await pool.query(`WITH selected AS (
    SELECT DISTINCT ON(u.request_id) u.request_id,u.created_at,${nativeFields}
    FROM usage_logs u ${nativeJoins}
    WHERE u.user_id=$1 AND u.api_key_id=ANY($2::text[]) AND u.created_at<=$3 AND u.request_id<>''
    ORDER BY u.request_id,u.created_at DESC
  ) SELECT to_jsonb(s)-'request_id'-'created_at' AS facts,count(*)::int n,min(created_at) AS first,
      (array_agg(jsonb_build_array(created_at,request_id) ORDER BY created_at DESC,request_id DESC)
        FILTER (WHERE attempt_count>0 AND (risk_bucket IN ('policy','policy_suspect') OR reason LIKE 'upstream:%' OR stop_reason='refusal')))[1:12] AS examples
    FROM selected s GROUP BY 1`,[owner,keys,until])
  const stages=initialStages()
  const examples=[]
  let total=0,first=null
  for(const {facts,n,first:at,examples:recent} of rows){
    const stage=historyStage(facts)
    stages[stage]=(stages[stage]||0)+n
    if(makeRef&&['gateway_refusal','upstream_refusal'].includes(stage))
      for(const [time,id] of recent||[])examples.push({at:time,id,stage})
    total+=n
    if(!first||at<first)first=at
  }
  const recent=examples.sort((a,b)=>b.at.localeCompare(a.at)||b.id.localeCompare(a.id)).slice(0,12)
  return {total,first,stages,...(makeRef?{recent:recent.map(({at,id,stage})=>({at,stage,ref:makeRef(id)}))}:{})}
}

const initialStages=()=>({ gateway_refusal:0, upstream_refusal: 0, local_block: 0, success: 0, unknown: 0 })
const historyVersion = 'authorized-history-v4'
const historyStage = r => classify(r).stage

export function findCounterexamples(event, rows, featureHash, feature=null) {
  const comparable = rows.filter(r => r.request_id !== event.request_id && r.final_state === 'verified'
    && r.user_id === event.user_id && r.api_key_id === event.api_key_id
    && r.inbound_device_id && r.inbound_device_id === event.inbound_device_id && r.upstream_model
    && r.upstream_model === event.upstream_model && (r.final_account_id || r.account_id)
    && (r.final_account_id || r.account_id) !== r.vm_id
    && (event.final_account_id || event.account_id)!==event.vm_id
    && (r.final_account_id || r.account_id) === (event.final_account_id || event.account_id)
    && (!feature || (r.source===event.source && r.attempt_count===1 && Date.parse(r.created_at)<Date.parse(event.created_at))))
  const unique = [...new Map(comparable.map(r => [r.request_id, r])).values()]
  const inspected = typeof featureHash === 'string' && featureHash ? unique.filter(r => Array.isArray(r.blocks)&&r.blocks.length) : []
  const matches = inspected.filter(r => r.blocks.some(b => b.hash === featureHash))
  const similar=feature?.signals?.length?inspected.filter(r=>r.blocks.some(b=>b.info.role===feature.role&&b.info.type===feature.type&&feature.signals.every(t=>safeSignals(b.info).includes(t)))):[]
  return { checked: inspected.length, comparable: unique.length, matches: matches.length, similar:similar.length,
    refs: matches.map(r => r.request_id), similarRefs:similar.map(r=>r.request_id),unknownDenominator:true,
    sameMaterial:null, comparisonScope:'whole_block_and_role_type_tags',
    conclusion:matches.length?'相同结构摘要在成功请求中出现，不能认定出现即拒答。':'当前反例检查不足以支持原因判断。' }
}

export function snapshotContent(snapshot,preferred){
 const wire=Array.isArray(snapshot)?snapshot:snapshot?.final
 if(preferred!=='worker'&&Array.isArray(wire)&&wire.length)return {source:'outbound',blocks:wire}
 const blocks=snapshot?.worker?.blocks
 if(preferred!=='outbound'&&Array.isArray(blocks)&&blocks.length)return {source:'worker',blocks}
 return {source:'none',blocks:[]}
}
function behaviorTags(blocks){
 const tags=new Set()
 for(const b of blocks){
  const actor=({tool_use:'调用',tool_result:'工具返回'})[b.info.type]||(b.info.role==='user'?'用户消息':b.info.role==='system'?'系统':'上下文')
  for(const signal of safeSignals(b.info))tags.add(actor+' · '+signal)
 }
 return tags
}
// Compare adjacent attempts on this page only. Never join accounts, devices or collection directions.
export function summarizeHistoryPage(page,cfg){
 const views=page.map(r=>r.scope_hash===scope(cfg,r)&&r.attempt_count===1?snapshotContent(r.snapshot):snapshotContent(null))
 const tags=views.map(v=>behaviorTags(v.blocks))
 const counts=new Map()
 const labels=page.map(()=>[])
 let comparable=0,checked=0
 for(const [i,r] of page.entries()){
  if(!refusalStages.has(historyStage(r)))continue
  checked++
  if(!r.inbound_device_id||!r.session_id||!r.outbound_session_id||!views[i].blocks.length||r.duration_ms==null||r.duration_ms<0)continue
  const same=x=>x.session_id===r.session_id&&x.api_key_id===r.api_key_id&&x.inbound_device_id===r.inbound_device_id&&x.attempt_count!==0
  const j=page.findIndex((x,k)=>k>i&&same(x)),prev=page[j]
  if(!prev||prev.final_state!=='verified'||prev.outbound_session_id!==r.outbound_session_id||views[i].source!==views[j].source||
    page.some((x,k)=>k!==i&&k!==j&&same(x)&&[prev.created_at,r.created_at].includes(x.created_at))||
    Date.parse(prev.created_at)>=Date.parse(r.created_at)||!(Date.parse(prev.created_at)<=Date.parse(r.created_at)-r.duration_ms))continue
  const sameConditions=x=>x.api_key_id===r.api_key_id&&x.inbound_device_id===r.inbound_device_id&&r.upstream_model&&r.upstream_model===x.upstream_model&&
    (r.final_account_id||r.account_id)&&(r.final_account_id||r.account_id)!==r.vm_id&&
    (r.final_account_id||r.account_id)===(x.final_account_id||x.account_id)&&(x.final_account_id||x.account_id)!==x.vm_id
  if(!sameConditions(prev))continue
  comparable++
  const candidates=page.flatMap((x,k)=>sameConditions(x)&&x.final_state==='verified'&&views[k].source===views[i].source&&x.created_at<r.created_at?[k]:[])
  for(const label of tags[i]){
    if(tags[j].has(label))continue
    labels[i].push(label)
    const group=counts.get(label)||{label,events:0,checked:new Set(),examples:new Set()}
    group.events++
    for(const k of candidates){
      group.checked.add(k)
      if(tags[k].has(label))group.examples.add(k)
    }
    counts.set(label,group)
  }
 }
 const groups=Array.from(counts.values(),g=>{
   for(const k of g.examples)if(!labels[k].includes(g.label))labels[k].push(g.label)
   return {label:g.label,events:g.events,checked:g.checked.size,examples:g.examples.size}
 }).sort((a,b)=>b.events-a.events)
 return {pairCoverage:{checked,comparable,missing:checked-comparable,unknown:false},groups,labels}
}

export async function historyPage(pool, cfg, keys, body = {}, ms = Date.now()) {
  if (!Array.isArray(keys) || !keys.every(k => typeof k === 'string') || !cfg.owner || !Number.isFinite(ms)) throw Error('invalid_history_scope')
  keys = [...new Set(keys)].sort()
  const scopeKey = mac(cfg, [historyVersion, cfg.owner, keys])
  let until = new Date(ms).toISOString(), after = null
  if (body.cursor) {
    if (typeof body.cursor !== 'string' || body.cursor.length > 2048) throw Error('invalid_history_cursor')
    let c
    try { c = JSON.parse(Buffer.from(body.cursor, 'base64url').toString('utf8')) } catch { throw Error('invalid_history_cursor') }
    if (!Array.isArray(c) || c.length !== 5 || c[0] !== scopeKey || c[4] !== mac(cfg, c.slice(0, 4))
      || !Number.isFinite(Date.parse(c[1])) || !Number.isFinite(Date.parse(c[2])) || typeof c[3] !== 'string'
      || Date.parse(c[1]) > ms || ms - Date.parse(c[1]) > 900000) throw Error('invalid_history_cursor')
    until = c[1]; after = [c[2], c[3]]
  }
  const since = '1970-01-01T00:00:00.000Z'
  const result = keys.length ? await pool.query(`SELECT u.request_id,u.user_id,u.api_key_id,u.inbound_device_id,u.session_id,
    u.created_at,${nativeFields},u.model,
    u.outbound_session_id,u.upstream_model,u.final_account_id,u.account_id,u.vm_id,u.duration_ms,
    b.scope_hash,b.snapshot->>'category' category,CASE WHEN pg_column_size(b.snapshot)<131072 THEN b.snapshot-'points' END AS snapshot
    FROM usage_logs u ${nativeJoins} LEFT JOIN recovery_blocks b ON b.request_id=u.request_id AND b.created_at>=now()-interval '7 days'
    WHERE u.user_id=$1 AND u.api_key_id=ANY($4::text[]) AND u.request_id<>'' AND u.created_at BETWEEN $2::text AND $3::text
      AND ($5::text IS NULL OR (u.created_at,u.request_id)<($5::text,$6::text))
    ORDER BY u.created_at DESC,u.request_id DESC LIMIT 51`, [cfg.owner,since,until,keys,after?.[0] || null,after?.[1] || null]) : { rows: [] }
  // Defense in depth for accidental scope expansion by adapters and duplicate joins.
  const unique = [...new Map(result.rows.filter(r => r.user_id === cfg.owner && keys.includes(r.api_key_id)
    && typeof r.request_id === 'string' && Date.parse(r.created_at)>=Date.parse(since) && Date.parse(r.created_at)<=Date.parse(until)
    && (!after || Date.parse(r.created_at)<Date.parse(after[0]) || Date.parse(r.created_at)===Date.parse(after[0]) && r.request_id<after[1]))
    .map(r => [r.request_id,r])).values()].sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at)||b.request_id.localeCompare(a.request_id))
  const page = unique.slice(0,50), last = page.at(-1)
  let next = null
  if (unique.length>50) { const c=[scopeKey,until,new Date(last.created_at).toISOString(),last.request_id]; next=Buffer.from(JSON.stringify([...c,mac(cfg,c)])).toString('base64url') }
  const stages = initialStages()
  const {pairCoverage,groups,labels}=cfg.diagnosisV3===false?{pairCoverage:{checked:0,comparable:0,unknown:true},groups:[],labels:[]}:summarizeHistoryPage(page,cfg)
  const rows = page.map((r,index)=>{
    const stage=historyStage(r); stages[stage]=(stages[stage]||0)+1
    const verified = r.scope_hash === scope(cfg,r)
    return { behaviors:labels[index]||[],at:r.created_at, stage, ref:r.request_id, category: stage==='gateway_refusal' ? 'gateway' : stage==='upstream_refusal' ? verified && categories.has(r.category) ? r.category : r.stop_reason==='refusal' ? 'missing' : 'gateway' : null }
  })
  const aggregate = (records, field) => {
    const groups = new Map()
    for (const row of records) {
      const name = row[field] || '未核实分类'
      groups.set(name, (groups.get(name)||0)+1)
    }
    return [...groups].map(([name,count])=>({name,count})).sort((a,b)=>b.count-a.count)
  }
  const reasonRank=aggregate(rows.filter(r=>refusalStages.has(r.stage)), 'category')
  const impactRank=aggregate(rows.filter(r=>r.stage!=='success'),'stage')
  return { rows,next,summary:{ independentRequests:rows.length,stages,reasonRank,impactRank,denominator:rows.length,denominatorScope:'current_page',
    pairCoverage,behaviorGroups:groups,counterexamples:{checked:0,matches:0,unknownDenominator:true},reasonProbability:null },
    coverage:{since:null,until,complete:!next&&!after,scope:'authorized_keys_retained_requests',retentionLimited:true,source:'usage_logs',
      denominatorScope:'current_page',missingReasons:['留存窗口以外及未采集请求未知','只比较本页可核验的相邻请求，缺失材料与跨页对照未计入'] } }
}
