import {readTrajectory,trajectoryPage} from './recovery-trajectory.mjs'
import {readStep,pageLines} from './recovery-step.mjs'
import {modelForScope} from './recovery-deep.mjs'
import {analyze,priorNotice} from './recovery-analysis-input.mjs'
import {readFacts} from './recovery-native-evidence.mjs'
import {classify} from './recovery-decision.mjs'
import {safeSignals} from './recovery-points.mjs'
import {randomUUID} from 'node:crypto'
import { eventRef, keyRef, canWrite, resolveScope, resolveEpisode, readState, link, enrich } from './recovery-episode.mjs'
import {historyPage,historyCounts,refusalDetails} from './recovery-refusals.mjs'
import { promptGuide } from './recovery-prompt.mjs'
import { createHash, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mac, steps, providerEvidence } from './recovery-evidence.mjs'
import { tenantConfig, currentPolicy, listTenants } from './recovery-tenants.mjs'
import {
  getKbSyncStatus,
  triggerKbIncrementalPr,
  deployKbFromMain,
  rollbackKbVersion,
  getActiveKbGraphData,
} from './recovery-kb-sync.mjs'

let testCacheHook = null
let gatewayCacheHooks = undefined
export function setCacheInvalidationHookForTest(hook) {
  testCacheHook = hook || null
}
async function loadGatewayCacheHooks() {
  if (testCacheHook) return testCacheHook
  if (gatewayCacheHooks !== undefined) return gatewayCacheHooks
  try {
    const [cacheMod, gateMod] = await Promise.all([
      import('../cache/index.mjs'),
      import('../protocol/intercept-gate.mjs'),
    ])
    gatewayCacheHooks = {
      notifyDbTablesMutated: cacheMod.notifyDbTablesMutated,
      invalidateRiskBanCache: gateMod.invalidateRiskBanCache,
    }
  } catch {
    gatewayCacheHooks = null
  }
  return gatewayCacheHooks
}
export async function invalidateGatewayRiskCache() {
  const hooks = await loadGatewayCacheHooks()
  if (!hooks) return false
  try { hooks.notifyDbTablesMutated?.(['refusal_device_blocks']) } catch {}
  try { await hooks.invalidateRiskBanCache?.({ kind: 'device' }) } catch {}
  try { await hooks.invalidateRiskBanCache?.() } catch {}
  return true
}

function loadPageBundle() {
  const pageHtml = readFileSync(new URL('./recovery-page.html', import.meta.url), 'utf8').replace(
    '/* PROMPT_GUIDE */',
    () => promptGuide.toString(),
  )
  const cspHash = (tag) =>
    "'sha256-" +
    createHash('sha256')
      .update(pageHtml.split('<' + tag + '>')[1].split('</' + tag + '>')[0])
      .digest('base64') +
    "'"
  const pageCsp =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'self'; script-src " +
    cspHash('script') +
    '; style-src ' +
    cspHash('style')
  return { pageHtml, pageCsp }
}
const { pageHtml: html, pageCsp: csp } = loadPageBundle()
const digest = (v) => createHash('sha256').update(v).digest('hex')

const KB_GRAPH_VENDORS = Object.freeze({
  'dagre.min.js': readFileSync(new URL('./kb-graph/vendor/dagre.min.js', import.meta.url)),
  'cytoscape.min.js': readFileSync(new URL('./kb-graph/vendor/cytoscape.min.js', import.meta.url)),
  'cytoscape-dagre.js': readFileSync(new URL('./kb-graph/vendor/cytoscape-dagre.js', import.meta.url)),
})

function loadKbGraphBundle() {
  const raw = readFileSync(new URL('./kb-graph/kb-graph.html', import.meta.url), 'utf8').replaceAll(
    './vendor/',
    '/api/panel/device-recovery/kb-graph/vendor/',
  )
  const scriptMatch = raw.match(/<script>([\s\S]*?)<\/script>/)
  const styleMatch = raw.match(/<style>([\s\S]*?)<\/style>/)
  const inlineScript = scriptMatch ? scriptMatch[1] : ''
  const styleBlock = styleMatch ? styleMatch[1] : ''
  const scriptHash = "'sha256-" + createHash('sha256').update(inlineScript).digest('base64') + "'"
  const styleHash = "'sha256-" + createHash('sha256').update(styleBlock).digest('base64') + "'"
  const graphCsp =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'self'; img-src data:; script-src 'self' " +
    scriptHash +
    '; style-src ' +
    styleHash
  return { graphHtml: raw, graphCsp }
}
const { graphHtml, graphCsp } = loadKbGraphBundle()

export function serveKbGraphPage(res) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': graphCsp,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  })
  res.end(graphHtml)
}

export function serveKbGraphVendor(res, filename) {
  if (!Object.hasOwn(KB_GRAPH_VENDORS, filename)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' })
    res.end('Not Found')
    return
  }
  res.writeHead(200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Cache-Control': 'public, max-age=86400, immutable',
    'X-Content-Type-Options': 'nosniff',
  })
  res.end(KB_GRAPH_VENDORS[filename])
}

export function serveRecoveryPage(res) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  })
  res.end(html)
}
const reasons = new Map([
  ['upstream:unable_to_respond', 'Claude 返回 Unable to Respond，网关按拒答累计次数锁定设备。'],
  ['upstream:usage_policy', 'Claude 拒绝了该请求，网关按拒答累计次数锁定设备。'],
  ['refusal_similar', '本次内容与此前拒答请求相似，网关在发送前拦截并记录设备限制。'],
])
// Keep eligibility and signed preview wording separate from all display labels.
const permittedReasons=new Set(['upstream:unable_to_respond','upstream:usage_policy','refusal_similar'])
class Denied extends Error {}
function requireThat(check, message = '无法核实本人身份或设备归属。') {
  if (!check) throw new Denied(message)
}
function calendar(ms) {
  const d = new Date(ms + 28800000)
  return {
    month: d.toISOString().slice(0, 7),
    reset: new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) - 28800000).toISOString(),
  }
}
let quotaReady = false
// Called outside any transaction (runRecovery/admin). Inside transactions quotaLimit only reads once this succeeded.
export async function ensureQuotaSchema(db) {
  if (quotaReady) return
  try {
    await db.query(
      `CREATE TABLE IF NOT EXISTS recovery_quota_overrides(owner_id text PRIMARY KEY,monthly_limit integer NOT NULL CHECK(monthly_limit BETWEEN 0 AND 1000),updated_by text NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
       CREATE TABLE IF NOT EXISTS recovery_quota_audit(id bigserial PRIMARY KEY,owner_id text NOT NULL,old_limit integer,new_limit integer,actor text NOT NULL,at timestamptz NOT NULL DEFAULT now())`)
    quotaReady = true
  } catch { console.warn('[recovery] quota override tables unavailable; using policy default') }
}
// Limit = admin override (database) > tenant/default value from the policy file (default 4).
async function quotaLimit(db, cfg) {
  if (quotaReady) {
    const { rows } = await db.query('SELECT monthly_limit FROM recovery_quota_overrides WHERE owner_id=$1', [cfg.owner])
    if (rows.length) return Number(rows[0].monthly_limit)
  }
  return cfg.monthlyQuota ?? 4
}
async function quota(db, cfg, time) {
  const { month, reset } = calendar(time)
  const { rows } = await db.query('SELECT count(*) AS n FROM recovery_receipts WHERE owner_id=$1 AND month_key=$2', [
    cfg.owner,
    month,
  ])
  const limit = await quotaLimit(db, cfg)
  return { remaining: Math.max(0, limit - Number(rows[0].n)), limit, reset }
}
async function devices(db, cfg, ms, lock = false) {
  const nowIso = new Date(ms).toISOString()
  const { rows } = await db.query(
    `SELECT to_jsonb(b) AS original,b.reason,b.violations,b.expires_at,b.device_id,
    src.user_id,src.api_key_id,src.session_id,src.inbound_device_id,src.request_id,src.created_at,
    src.attempt_count,src.final_state,src.model,src.stop_reason,src.error_code,
    CASE WHEN src.attempt_count=1 AND src.stop_reason='refusal' THEN
       (SELECT count(*)=1 AND bool_and(NULLIF(a.provider_request_id,'') IS NOT NULL) FROM request_attempts a WHERE a.request_id=src.request_id)
       ELSE false END AS has_provider,
    (SELECT md5((snapshot-'points')::text) FROM recovery_blocks WHERE request_id=src.request_id) AS evidence_version,
    k.name AS key_name,k.expires_at AS key_expiry,k.status,k.deleted_at,
    EXISTS(SELECT 1 FROM api_keys ak WHERE ak.user_id=src.user_id AND ak.status='active' AND ak.deleted_at IS NULL
      AND (ak.expires_at IS NULL OR ak.expires_at>$3)) AS has_any_active_key,
    NOT EXISTS(SELECT 1 FROM usage_logs p WHERE p.inbound_device_id=b.identity_value
      AND p.user_id IS DISTINCT FROM src.user_id) AS same_tenant,
    NOT EXISTS(SELECT 1 FROM risk_device_aliases a WHERE a.device_key=b.device_id) AS no_alias,
    NOT EXISTS(SELECT 1 FROM refusal_device_blocks d WHERE d.identity_value=b.identity_value
      AND d.subject_kind='device' AND d.device_id<>b.device_id) AS single_device
    FROM refusal_device_blocks b
    LEFT JOIN usage_logs u ON u.request_id=b.source_request_id
    LEFT JOIN refusal_evidence_logs rel ON u.request_id IS NULL AND rel.request_id=b.source_request_id
    LEFT JOIN LATERAL (
      SELECT CASE WHEN rel.summary_json IS NOT NULL AND octet_length(rel.summary_json)<=65536 AND rel.summary_json IS JSON OBJECT
        THEN rel.summary_json::jsonb END AS j OFFSET 0
    ) ev ON true
    CROSS JOIN LATERAL (
      SELECT
        COALESCE(u.user_id, ev.j->>'user_id') AS user_id,
        COALESCE(u.api_key_id, ev.j->>'api_key_id') AS api_key_id,
        COALESCE(u.session_id, ev.j->>'session_id') AS session_id,
        COALESCE(u.inbound_device_id, ev.j->>'inbound_device_id') AS inbound_device_id,
        COALESCE(u.request_id, ev.j->>'request_id') AS request_id,
        COALESCE(u.created_at, ev.j->>'created_at', ev.j->>'ts') AS created_at,
        COALESCE(u.attempt_count, CASE WHEN (ev.j->>'attempt_count') ~ '^-?[0-9]{1,6}$' THEN (ev.j->>'attempt_count')::int ELSE 1 END) AS attempt_count,
        COALESCE(u.final_state, ev.j->>'final_state', 'rejected') AS final_state,
        COALESCE(u.model, ev.j->>'model', ev.j->>'requested_model', 'claude-opus-4-6') AS model,
        COALESCE(u.stop_reason, ev.j->>'stop_reason') AS stop_reason,
        COALESCE(u.error_code, ev.j->>'error_code') AS error_code
    ) src
    JOIN users us ON us.id=src.user_id AND us.username=$2 AND us.role='user' AND us.status='active' AND us.deleted_at IS NULL
    LEFT JOIN api_keys k ON k.id=src.api_key_id AND k.user_id=src.user_id
    WHERE src.user_id=$1 AND b.subject_kind='device'
      AND src.session_id IS NOT NULL AND src.session_id<>''
      AND src.inbound_device_id IS NOT NULL AND src.inbound_device_id<>''
      AND b.identity_value=src.inbound_device_id AND b.session_id=src.session_id
    ORDER BY src.created_at DESC,b.device_id LIMIT 101 ` + (lock ? 'FOR UPDATE OF b FOR SHARE OF us' : ''),
    [cfg.owner, cfg.username, nowIso],
  )
  const visible=rows.slice(0,100)
    .filter((r) => {
      const sourceKeyValid = r.status === 'active' && !r.deleted_at && (!r.key_expiry || Date.parse(r.key_expiry) > ms)
      const inDiagnoseKeys = cfg.diagnoseKeys === undefined || (Array.isArray(cfg.diagnoseKeys) && cfg.diagnoseKeys.includes(r.api_key_id))
      return inDiagnoseKeys && (sourceKeyValid || r.has_any_active_key === true)
    })
    .map((r) => {
      const sourceKeyValid = r.status === 'active' && !r.deleted_at && (!r.key_expiry || Date.parse(r.key_expiry) > ms)
      const active = r.expires_at === null ? true : Number.isFinite(Date.parse(r.expires_at)) ? Date.parse(r.expires_at) > ms : null
      const unlockKeyOk = cfg.unlockKeys === undefined || (Array.isArray(cfg.unlockKeys) && cfg.unlockKeys.includes(r.api_key_id))
      const sameTenantOk = r.same_tenant !== false
      const isolationOk = sameTenantOk && Boolean(r.no_alias) && Boolean(r.single_device)
      const claudeModelOk = /^claude-/i.test(r.model)
      const reasonAllowed =
        permittedReasons.has(r.reason) &&
        ((r.reason.startsWith('upstream:') && r.final_state === 'rejected' && Number(r.attempt_count) > 0) ||
          (r.reason === 'refusal_similar' && ['rejected', 'refusal_similar'].includes(r.final_state)))
      const eligible =
        active === true &&
        rows.length <= 100 &&
        canWrite(cfg) &&
        unlockKeyOk &&
        isolationOk &&
        claudeModelOk &&
        reasonAllowed
      const ineligibleReason = !active || eligible ? null
        : rows.length > 100 ? '近期设备锁超过 100 条，当前按只读展示。'
        : !canWrite(cfg) ? '当前处于只读模式（或管理员代查视角），不执行租户自助解封写入。'
        : !unlockKeyOk ? '触发该设备锁的密钥不在自助解封白名单内。'
        : !sameTenantOk ? '该设备存在跨账号（跨租户）共用记录，需管理员人工复核解封。'
        : !r.no_alias ? '该设备关联多标识别名记录，需管理员人工复核解封。'
        : !r.single_device ? '同一设备标识存在多条冲突锁记录，需管理员人工复核解封。'
        : !claudeModelOk ? '仅支持 Claude 模型拒答触发的设备锁自助解封。'
        : '该封禁原因类型需管理员人工复核解封。'
      const displayKeyName = r.key_name
        ? sourceKeyValid ? r.key_name : r.key_name + '（原密钥已停用）'
        : '历史密钥'
      return {
        r,
        view: {
          ref:eventRef(cfg,r),keyRef:keyRef(cfg,r.api_key_id),keyName:displayKeyName,expiresAt:r.expires_at,
          active,
          eligible,
          ...(ineligibleReason ? { ineligibleReason } : {}),
          at: r.created_at,
          violations: r.violations,
          stage:classify(r).stage,
          reason: reasons.get(r.reason) || '该类型需管理员复核。',
        },
      }
    })
  visible.limited=rows.length>100
  return visible
}
const replyFor = id => '已了解当前锁定及证据范围，确认解除设备锁 '+id
const receiptId = (cfg,id) => digest(JSON.stringify(['episode-v2',cfg.owner,id]))
function signature(cfg,token,item,stamp,nonce,remaining) {
  const {r,view}=item
  return mac(cfg,['preview-v2',cfg.version,digest(token),view.ref,r.original,r.request_id,r.created_at,
    r.attempt_count,r.model,r.final_state,r.key_name,r.evidence_version,view.reason,stamp,nonce,remaining])
}
function preview(cfg,token,item,q,ms) {
  requireThat(item.view.eligible && q.remaining>0,'当前不可自助解除，请刷新状态。')
  const nonce=randomUUID()
  const stamp=String(ms)
  const sig=signature(cfg,token,item,stamp,nonce,q.remaining)
  const previewRef=[stamp,item.view.ref,nonce,q.remaining,sig].join('.')
  const planId=digest(previewRef).slice(0,32)
  const end=Math.min(ms+900000,Date.parse(q.reset),item.r.expires_at?Date.parse(item.r.expires_at):Infinity)
  return {planId,ref:item.view.ref,previewRef,reply:replyFor(planId),validUntil:new Date(end).toISOString(),quotaAfter:q.remaining-1}
}
async function receipt(pool,cfg,body,ms) {
  requireThat(/^[a-f0-9]{32}$/.test(body.planId))
  const {rows:[row]}=await pool.query(`SELECT rolled_back_at,session_locked,applied_at,
    before_row->>'device_id' AS device, before_row->>'source_request_id' AS source
    FROM recovery_receipts WHERE ticket_hash=$1 AND owner_id=$2`,[receiptId(cfg,body.planId),cfg.owner])
  const q=await quota(pool,cfg,ms)
  if(!row)return {...q,planId:body.planId,state:'unknown'}
  const list=await devices(pool,cfg,ms)
  const current=list.find(x=>x.r.device_id===row.device)
  return {...q,state:row.rolled_back_at?'rolled_back':'unlocked',planId:body.planId,appliedAt:row.applied_at,
    session_locked:row.session_locked,current:current?{...current.view,replacement:current.r.request_id!==row.source}:null}
}
// The remaining-count segment follows the configurable monthly limit (0–1000), not a fixed 1–4.
export const PREVIEW_REF=/^\d{13}\.[a-f0-9]{64}\.[a-f0-9-]{36}\.\d{1,4}\.[a-f0-9]{64}$/
async function confirm(pool,cfg,token,body,clock) {
  requireThat(canWrite(cfg)&&typeof body.previewRef==='string' &&
    PREVIEW_REF.test(body.previewRef) &&
    body.planId===digest(body.previewRef).slice(0,32)&&body.ack===replyFor(body.planId),'确认内容或预览不匹配，请刷新。')
  const [stamp,ref,nonce,remaining,sig]=body.previewRef.split('.')
  const id=receiptId(cfg,body.planId)
  const db = await pool.connect()
  let unlocked = false
  try {
    await db.query('BEGIN')
    await db.query("SET LOCAL lock_timeout='3s'")
    await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['recovery:' + cfg.owner])
    const old = await db.query(
      'SELECT session_locked,rolled_back_at FROM recovery_receipts WHERE ticket_hash=$1 AND owner_id=$2',
      [id, cfg.owner],
    )
    if (old.rowCount) {
      requireThat(!old.rows[0].rolled_back_at, '本次操作已回滚，请刷新。')
      const response = {
        state: 'unlocked',
        session_locked: old.rows[0].session_locked,
        ...(await quota(db, cfg, clock())),
      }
      await db.query('COMMIT')
      return response
    }
    const item = (await devices(db, cfg, clock(), true)).find((x) => x.view.ref === ref)
    const ms = clock()
    requireThat(
      ms >= Number(stamp) && ms - Number(stamp) < 900000 && calendar(ms).month === calendar(Number(stamp)).month,
      '确认已过期，请重新查看。',
    )
    requireThat(
      item?.view.eligible && timingSafeEqual(Buffer.from(signature(cfg, token, item, stamp,nonce,Number(remaining))), Buffer.from(sig)),
      '设备状态已改变，请刷新。',
    )
    const r = item.r
    const q = await quota(db, cfg, ms)
    requireThat(q.remaining>0 && q.remaining===Number(remaining),'额度变化，请重新预览。')
    const at = new Date(ms).toISOString()
    // Reset violations=0 so a single subsequent false refusal does not immediately re-trigger permanent ban;
    // the pre-unban violations count remains permanently preserved in recovery_receipts.before_row.
    const updated = await db.query(
      `UPDATE refusal_device_blocks b SET expires_at=$1::text, violations=0 WHERE device_id=$2 AND to_jsonb(b)=$3::jsonb
      AND (expires_at IS NULL OR expires_at::timestamptz>$1::text::timestamptz) RETURNING to_jsonb(b) AS saved`,
      [at, r.device_id, JSON.stringify(r.original)],
    )
    requireThat(updated.rowCount === 1 && updated.rows[0].saved.expires_at === at, '锁状态已改变，请刷新。')
    const sk = 'risk:' + digest(JSON.stringify(['user:' + cfg.owner, 'session', r.session_id]))
    const locked =
      (
        await db.query(
          `SELECT 1 FROM refusal_device_blocks WHERE subject_kind='session' AND device_id=$1 AND
      (expires_at IS NULL OR expires_at::timestamptz>$3::timestamptz) UNION ALL SELECT 1 FROM refusal_session_blocks WHERE session_id=$2 LIMIT 1`,
          [sk, r.session_id, at],
        )
      ).rowCount > 0
    await db.query(
      `INSERT INTO recovery_receipts(ticket_hash,owner_id,month_key,applied_at,before_row,after_row,session_locked)
      VALUES($1,$2,$3,$4,$5,$6,$7)`,
      [id, cfg.owner, calendar(ms).month, at, r.original, updated.rows[0].saved, locked],
    )
    await db.query('COMMIT')
    unlocked = true
    return { state: 'unlocked', session_locked: locked, remaining: q.remaining - 1, limit: q.limit, reset: q.reset }
  } catch (e) {
    await db.query('ROLLBACK').catch(() => {})
    throw e
  } finally {
    db.release()
    if (unlocked) await invalidateGatewayRiskCache()
  }
}
// The snapshot itself is never a wire format. Keep internal digests, identities and archives local.
export function publicEvidence(report){
 const {source,status,previous,current,totals,comparison,coverage,note,omitted,cases,counterexamples,diagnosis,diagnosisDisabled,gaps}=report
 const block=b=>b&&({role:b.role,type:b.type,chars:b.chars,signals:safeSignals(b)})
 const changes=(report.changes||[]).map(({path,from,action,before,after,why})=>({path,from,action,before:block(before),after:block(after),why}))
 const findings=(report.findings||[]).slice(0,24).map(({path,actor,kind,action,description,beforeChars,afterChars,editable,pairStatus,newSignals,priorSignals,excerpt})=>({path,actor,kind,action,description,beforeChars,afterChars,editable,pairStatus,newSignals,priorSignals,excerpt}))
 const prompts=(report.prompts||[]).map(({path,chars,hints})=>({path,chars,hints:hints.map(({paragraph,sentence,kind,timeout,english})=>({paragraph,sentence,kind,timeout,english}))}))
 return {source,status,previous,current,totals,comparison,coverage,note,omitted,cases,counterexamples,diagnosis,diagnosisDisabled,gaps,changes,findings,prompts}
}
async function diagnosticResponse(pool,cfg,row,ms) {
 let timer
 const fallback={status:'unavailable',source:'unknown',gaps:['analysis_unavailable'],note:'本次未能核实相邻步骤，可复制复核单。'}
 const work=async()=>{
   const facts=cfg.diagnosisV4!==false&&cfg.diagnosisV3!==false?await readFacts(pool,cfg,row,ms):{}
   if(!facts)return fallback
   const current={...row,...facts}
   const report=await steps(pool,cfg,current)
   return publicEvidence(await enrich(pool,cfg,current,report,ms))
 }
 try{
   return await Promise.race([work(),new Promise(resolve=>{timer=setTimeout(()=>resolve(fallback),5000)})])
 }catch{return fallback}finally{clearTimeout(timer)}
}

async function loadStepReadOnly(pool,cfg,row,ms,reader=readStep){
  const signal=AbortSignal.timeout(5000)
  const db=await pool.connect()
  try{
    await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY')
    await db.query("SET LOCAL statement_timeout='3500ms'")
    const view=await reader(db,cfg,row,ms,signal)
    if(view){
      const facts=await readFacts(db,cfg,row,ms)
      requireThat(facts)
      const provider=await providerEvidence(db,cfg,row,facts)
      view.index.provider=provider
      view.index.version=mac(cfg,[view.index.version,provider]).slice(0,32)
    }
    signal.throwIfAborted()
    await db.query('COMMIT')
    return view
  }catch(error){
    await db.query('ROLLBACK').catch(()=>{})
    if(signal.aborted||error.code==='57014')requireThat(false,'本次审阅读取超时，可重试读取，不会重发原请求。')
    throw error
  }finally{db.release()}
}

function keyAuthorizedForAnalysis(keys, cfg, row) {
  if (keys.some(k => k.id === row.api_key_id)) return true
  return cfg.diagnoseKeys === undefined && row.user_id === cfg.owner && keys.length > 0
}

// Only identical, concurrently replayed submissions share work. No report cache.
const running=new Map()
async function startAnalysis(pool,cfg,auth,item,body,ms,clock){
  const activeKeys=await resolveScope(pool,cfg,ms)
  requireThat(keyAuthorizedForAnalysis(activeKeys,cfg,item.r))
  const root=body.action==='root_analysis'
  const scope=root?body.scope:body.action==='trajectory_analysis'?'trajectory':body.action==='step_analysis'?'step':'episode'
  requireThat(['step','trajectory','episode'].includes(scope))
  const allowed=root?['action','ref','submission','scope','version']:['action','ref','version']
  requireThat(Object.keys(body).every(k=>allowed.includes(k)))
  if(root)requireThat(typeof body.submission==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(body.submission))
  if(scope==='trajectory')requireThat(cfg.trajectoryReview===true&&cfg.stepReview===true)
  if(!root&&scope!=='episode')requireThat(cfg.stepReview===true&&typeof body.version==='string')
  // A disabled text-review permission still allows analysis of the event metadata.
  const metadata=async(db,config,row,stamp)=>{
    const facts=await readFacts(db,config,row,stamp)
    if(!facts)return null
    const stage=classify(facts,[],stamp).stage
    const gaps=['本次未启用正文审阅，仅核实事件。','出站次数：'+String(facts.attempt_count??'未知')]
    return {index:{stage,gaps,version:mac(config,['metadata',row.request_id,row.created_at,stage,gaps]).slice(0,32)}}
  }
  const reader=cfg.stepReview!==true?metadata:scope==='trajectory'?readTrajectory:readStep
  const view=await loadStepReadOnly(pool,cfg,item.r,ms,reader)
  if(view&&reader!==metadata){
    const facts=await readFacts(pool,cfg,item.r,ms)
    requireThat(facts)
    view.index.gaps=[...view.index.gaps,...[
      ['出站尝试',facts.attempt_count],['网关 HTTP',facts.status],['上游 HTTP',facts.upstream_status],
      ['设备累计记录',facts.violations],['后续本地设备拦截',facts.device_hits],['后续本地会话拦截',facts.session_hits]
    ].filter(([,n])=>Number.isSafeInteger(n)).map(([k,n])=>k+'：'+n)]
    if(facts.session_source)view.index.gaps.push('根会话有独立限制记录。')
    if(facts.device_source)view.index.gaps.push('此请求关联设备限制记录。')
  }
  requireThat(view,'本次事件无法核实，请联系管理员。')
  requireThat(body.version===undefined||body.version===view.index.version,'审阅材料已变化，请重新选择事件。')
  // Fail closed if an archive belongs to another request. Missing or expired evidence
  // remains an explicit gap and does not suppress the analysis of available facts.
  requireThat(![view.current,view.previous,view.success,...(view.frames||[])].some(s=>s?.state==='scope_mismatch'))
  const key=mac(cfg,['analysis-05',auth.id,body.ref,view.index.version,scope,body.submission||randomUUID()])
  if(running.has(key))return running.get(key)
  const pending=analyze(view,cfg,undefined,modelForScope(cfg,item.r))
  running.set(key,pending)
  try{
    const result=await pending
    if(result.mode==='agent'){
      const at=clock(),keys=await resolveScope(pool,cfg,at)
      requireThat(keyAuthorizedForAnalysis(keys,cfg,item.r))
      const fresh=await resolveEpisode(pool,cfg,keys,await devices(pool,cfg,at),body.ref,at)
      requireThat(fresh?.r.request_id===item.r.request_id)
      const now=await loadStepReadOnly(pool,cfg,fresh.r,at,reader)
      requireThat(now?.index.version===view.index.version,'审阅材料已变化，请重新选择事件。')
    }
    return result
  }finally{running.delete(key)}
}
export async function runRecovery(pool, cfg, auth, body, clock = Date.now) {
  if (body.action === 'kb_graph_data') {
    requireThat(
      (auth.role === 'user' || auth.role === 'admin') && auth.token?.startsWith('kin-panel-'),
      '请先登录控制台后查看本体知识图谱。',
    )
    return getActiveKbGraphData(currentPolicy())
  }
  requireThat(
    cfg &&
      auth.id === cfg.owner &&
      auth.username === cfg.username &&
      auth.role === 'user' &&
      auth.token?.startsWith('kin-panel-'),
    '当前账号不在已开通或仅限试点范围内，请使用本人已授权账号登录或联系管理员。',
  )
  await ensureQuotaSchema(pool)
  const ms=clock()
  const keys=await resolveScope(pool,cfg,ms)
  if(body.action==='receipt')return receipt(pool,cfg,body,ms)
  if(body.action==='confirm'){
    await confirm(pool,cfg,auth.token,body,clock)
    return receipt(pool,cfg,body,clock())
  }
  if(body.action==='history'){
    const selected=keys.filter(k=>!body.keyRef||keyRef(cfg,k.id)===body.keyRef)
    requireThat(!body.keyRef||selected.length)
    const page=await historyPage(pool,cfg,selected.map(k=>k.id),body,ms)
    if(!body.cursor&&selected.length){
      page.summary.retained=await historyCounts(pool,cfg.owner,selected.map(k=>k.id),page.coverage.until,id=>link(cfg,id,ms))
      page.coverage.from=page.summary.retained.first
    }
    for(const row of page.rows)row.ref=link(cfg,row.ref,ms)
    return page
  }
  const list=await devices(pool,cfg,ms)
  if(body.action==='locate'){
    requireThat(typeof body.requestId==='string'&&body.requestId.length>0&&body.requestId.length<=256)
    const ref=link(cfg,body.requestId,ms)
    const match=await resolveEpisode(pool,cfg,keys,list,ref,ms)
    requireThat(match)
    return {ref}
  }
  if (['refusals','refusal_review','refusal_block'].includes(body.action)) {
    const data = await refusalDetails(pool,cfg,list,body,ms,undefined,cfg.stepReview===true?id=>link(cfg,id,ms):undefined)
    requireThat(data, '记录已变化或不可用，请刷新拒答详情。')
    return data
  }
  const q=await quota(pool,cfg,ms)
  if(body.action==='list')return {...q,mode:canWrite(cfg)?'write':'read',asOf:new Date(ms).toISOString(),
    limited:list.limited,keys:keys.map(k=>({ref:keyRef(cfg,k.id),name:k.name})),devices:list.map(x=>x.view).sort((a,b)=>Number(b.active)-Number(a.active))}
  const item=await resolveEpisode(pool,cfg,keys,list,body.ref,ms)
  requireThat(item,'事件引用已失效或不在可见范围，请刷新。')
  if(['root_analysis','trajectory_analysis','step_analysis','review','deep','diagnose'].includes(body.action))
    return startAnalysis(pool,cfg,auth,item,body,ms,clock)
  if(['trajectory_index','trajectory_page'].includes(body.action)){
    requireThat(cfg.stepReview===true&&cfg.trajectoryReview===true,'任务轨迹未启用。')
    const index=body.action==='trajectory_index',page=body.action==='trajectory_page'
    const allowed=['action','ref',...(index?[]:['version']),...(page?['step','block','offset']:[])]
    requireThat(Object.keys(body).length===allowed.length&&allowed.every(k=>Object.hasOwn(body,k)),'审阅请求含有不支持的字段。')
    requireThat(index||typeof body.version==='string'&&/^[a-f0-9]{32}$/.test(body.version),'材料版本无效，请重新选择事件。')
    requireThat(!page||Number.isSafeInteger(body.step)&&body.step>0&&typeof body.block==='string'&&/^b\d{1,5}$/.test(body.block)
      &&Number.isSafeInteger(body.offset)&&body.offset>=0,'此位置不可用，请刷新材料。')
    const view=await loadStepReadOnly(pool,cfg,item.r,ms,readTrajectory)
    requireThat(view,'本次事件没有可核实的出站拒答轨迹。请核对来源事件或留存时限。')
    if(index)return view.index
    requireThat(body.version===view.index.version,'审阅材料已变化，请重新选择事件。')
    if(page){
      const result=trajectoryPage(view,body)
      requireThat(result,'此位置不可用，请刷新材料。')
      return result
    }
  }
  if(['step_index','step_page'].includes(body.action)){
    requireThat(cfg.stepReview===true,'此入口未启用。')
    const allowed=['action','ref',...(body.action==='step_index'?[]:['version']),...(body.action==='step_page'?['side','block','offset']:[])]
    requireThat(Object.keys(body).every(k=>allowed.includes(k)),'审阅请求含有不支持的字段。')
    const view=await loadStepReadOnly(pool,cfg,item.r,ms)
    requireThat(view,'无法核对此次事件，请重新选择。')
    if(body.action==='step_index'){
      if(view.source)view.index.sourceRef=link(cfg,view.source,ms)
      view.index.notice=priorNotice(view.index)
      return view.index
    }
    requireThat(body.version===view.index.version,'审阅材料已变化，请重新选择事件。')
    if(body.action==='step_page'){
      const page=pageLines(view,body)
      requireThat(page,'此位置不可用，请刷新材料。')
      return page
    }
  }
  if(body.action==='episode'){
    const state=await readState(pool,cfg,item,q,ms)
    if(cfg.stepReview!==true)state.metadataOnly=true
    const r=item.r
    if(r.attempt_count>0&&r.session_id&&r.inbound_device_id){
      const {rows}=await pool.query(`SELECT outbound_session_id,created_at,count(*) OVER() AS n FROM usage_logs
        WHERE user_id=$1 AND api_key_id=$2 AND inbound_device_id=$3 AND session_id=$4
        AND created_at<=$5 AND (attempt_count IS NULL OR attempt_count<>0) ORDER BY created_at DESC LIMIT 3`,
        [cfg.owner,r.api_key_id,r.inbound_device_id,r.session_id,r.created_at])
      const [last,prior,older]=rows
      const ambiguous=!prior||prior.created_at===last.created_at||prior.created_at===older?.created_at
      if(last&&ambiguous)state.notice=priorNotice({current:{step:Number(last.n)}})
      else if(last&&(!last.outbound_session_id||prior.outbound_session_id!==last.outbound_session_id)){
        state.notice=cfg.stepReview===true?'出站会话发生变化。审阅时将核实能否比较两步的入站记录。':
          '由于出站会话变化且无法查阅正文，无法核实上一步内容。请联系管理员核查。'
      }
    }
    return state
  }
  if(body.action==='preview'){
    const target=list.find(x=>x.view.ref===(item.view.canonicalRef||item.view.ref))
    requireThat(target)
    return {...preview(cfg,auth.token,target,q,ms),ref:body.ref}
  }
  if(body.action==='evidence'){
    return {steps:await diagnosticResponse(pool,cfg,item.r,ms)}
  }
  if(body.action==='prompt'){
    const report=await steps(pool,cfg,item.r,true)
    return {prompts:report.prompts||[],source:report.source,current:report.current}
  }
  if(body.action==='deep_status')return {deep:{status:'expired'}}
  requireThat(false,'不支持此请求。')
}

const OWNER_ID = /^[A-Za-z0-9_-]{8,64}$/
const ADMIN_READONLY_ACTIONS = new Set([
  'list','episode','history','locate','step_index','step_page',
  'trajectory_index','trajectory_page','root_analysis','step_analysis',
  'trajectory_analysis','evidence','prompt','refusals','refusal_block',
])

async function resolveAdminTenantEntries(db, policy) {
  const configured = listTenants(policy)
  if (policy?.mode !== 'all') return configured
  const byOwner = new Map(configured.map(t => [t.owner, t]))
  const { rows } = await db.query("SELECT id,username FROM users WHERE role='user' AND status='active' AND deleted_at IS NULL ORDER BY username")
  for (const u of rows) {
    if (!byOwner.has(u.id)) {
      byOwner.set(u.id, { owner: u.id, username: u.username, enabled: true, monthlyQuota: null })
    }
  }
  return [...byOwner.values()]
}

async function queryAdminDeviceLocks(db, ms) {
  const { rows } = await db.query(
    `SELECT /* AS admin_locks_marker */
      b.device_id, b.reason, b.violations, COALESCE(b.hit_count,0)::int AS hit_count,
      b.first_seen_at, COALESCE(b.last_seen_at,b.first_seen_at) AS last_seen_at, b.expires_at,
      COALESCE(u.user_id, ev.j->>'user_id') AS owner_id,
      us.username,
      k.name AS key_name,
      COALESCE(u.model, ev.j->>'model', ev.j->>'requested_model') AS model
    FROM refusal_device_blocks b
    LEFT JOIN usage_logs u ON u.request_id=b.source_request_id
    LEFT JOIN refusal_evidence_logs rel ON u.request_id IS NULL AND rel.request_id=b.source_request_id
    LEFT JOIN LATERAL (
      SELECT CASE WHEN rel.summary_json IS NOT NULL AND octet_length(rel.summary_json)<=65536 AND rel.summary_json IS JSON OBJECT
        THEN rel.summary_json::jsonb END AS j OFFSET 0
    ) ev ON true
    LEFT JOIN users us ON us.id=COALESCE(u.user_id, ev.j->>'user_id')
    LEFT JOIN api_keys k ON k.id=COALESCE(u.api_key_id, ev.j->>'api_key_id')
    WHERE b.subject_kind='device'
    ORDER BY COALESCE(b.last_seen_at,b.first_seen_at) DESC
    LIMIT 60`,
  )
  return rows
    .map((r) => {
      const active = r.expires_at === null ? true : Number.isFinite(Date.parse(r.expires_at)) ? Date.parse(r.expires_at) > ms : false
      return {
        deviceShort: String(r.device_id || '').slice(0, 16),
        owner: r.owner_id || null,
        username: r.username || '未知租户',
        keyName: r.key_name || '历史密钥',
        model: r.model || '未知模型',
        reason: reasons.get(r.reason) || r.reason || '未知原因',
        rawReason: r.reason,
        violations: Number(r.violations ?? 0),
        hitCount: Number(r.hit_count ?? 0),
        firstSeenAt: r.first_seen_at,
        lastSeenAt: r.last_seen_at,
        expiresAt: r.expires_at,
        active,
      }
    })
    .sort((a, b) => Number(b.active) - Number(a.active) || String(b.lastSeenAt || '').localeCompare(String(a.lastSeenAt || '')))
}

export async function runAdmin(db, auth, body, clock = Date.now, policy = currentPolicy(), kbDeps = {}) {
  requireThat(auth.role === 'admin' && auth.token?.startsWith('kin-panel-'), '需要管理员登录。')
  const ms = clock()

  // Admin-only GitOps KB sync endpoints (`account-bans-kb`), completely unreachable from tenant `runRecovery()`.
  if (body.action === 'kb_graph_data') {
    return getActiveKbGraphData(policy)
  }
  if (body.action === 'kb_sync_status') {
    return getKbSyncStatus(policy, kbDeps)
  }
  if (body.action === 'kb_sync_create_pr') {
    return triggerKbIncrementalPr(policy, { ...kbDeps, now: ms, actor: auth.username || 'admin' })
  }
  if (body.action === 'kb_sync_deploy_main') {
    return deployKbFromMain(policy, { ...kbDeps, now: ms, actor: auth.username || 'admin' })
  }
  if (body.action === 'kb_sync_rollback') {
    requireThat(body.targetSha === undefined || typeof body.targetSha === 'string', '回滚版本参数无效。')
    return rollbackKbVersion(policy, body.targetSha, { now: ms, actor: auth.username || 'admin' })
  }

  await ensureQuotaSchema(db)
  const { month, reset } = calendar(ms)
  const usage = async (cfg) => {
    const used = Number((await db.query('SELECT count(*) AS n FROM recovery_receipts WHERE owner_id=$1 AND month_key=$2', [cfg.owner, month])).rows[0].n)
    const limit = await quotaLimit(db, cfg)
    return { used, limit, remaining: Math.max(0, limit - used) }
  }

  // Admin read-only tenant inspection delegation (`asOwner`)
  if (typeof body.asOwner === 'string' && body.asOwner) {
    requireThat(OWNER_ID.test(body.asOwner) && ADMIN_READONLY_ACTIONS.has(body.action), '管理员代查仅支持只读诊断动作。')
    const { rows } = await db.query("SELECT id,username FROM users WHERE id=$1 AND role='user' AND status='active' AND deleted_at IS NULL", [body.asOwner])
    requireThat(rows.length === 1, '目标租户不存在或不可用。')
    const baseCfg = tenantConfig(rows[0].id, rows[0].username, policy)
    requireThat(baseCfg, '该租户不在自助解封策略范围内。')
    const roCfg = Object.freeze({ ...baseCfg, writes: false, episodeWrites: false })
    const { asOwner: _omit, ...innerBody } = body
    const res = await runRecovery(db, roCfg, { id: roCfg.owner, username: roCfg.username, role: 'user', token: auth.token }, innerBody, clock)
    return body.action === 'list' ? { ...res, adminInspecting: { owner: roCfg.owner, username: roCfg.username } } : res
  }

  if (body.action === 'tenants' || body.action === 'list') {
    const entries = await resolveAdminTenantEntries(db, policy)
    const out = []
    for (const t of entries) {
      const cfg = tenantConfig(t.owner, t.username, policy)
      out.push({ ...t, ...(cfg ? await usage(cfg) : {}) })
    }
    if (body.action === 'tenants') {
      return { mode: policy?.mode ?? 'off', defaultQuota: policy?.defaults.monthlyQuota ?? null, month, tenants: out }
    }
    const allLocks = await queryAdminDeviceLocks(db, ms)
    const activeLocks = allLocks.filter(x => x.active)
    return {
      adminMode: true,
      policyMode: policy?.mode ?? 'off',
      defaultQuota: policy?.defaults?.monthlyQuota ?? 4,
      month,
      reset,
      asOf: new Date(ms).toISOString(),
      remaining: 0,
      limit: 0,
      tenants: out,
      activeLocks,
      recentLocks: allLocks.slice(0, 25),
    }
  }

  if (body.action === 'quota_get' || body.action === 'quota_set') {
    requireThat(typeof body.owner === 'string' && OWNER_ID.test(body.owner), '租户标识无效。')
    const { rows } = await db.query("SELECT id,username FROM users WHERE id=$1 AND role='user' AND status='active' AND deleted_at IS NULL", [body.owner])
    requireThat(rows.length === 1, '租户不存在或不可用。')
    const cfg = tenantConfig(rows[0].id, rows[0].username, policy)
    requireThat(cfg, '该租户不在自助解封范围内。')
    if (body.action === 'quota_get') return { owner: cfg.owner, username: cfg.username, ...(await usage(cfg)), default: cfg.monthlyQuota }
    requireThat(quotaReady, '额度表不可用，未修改。')
    const next = body.limit
    requireThat(next === null || (Number.isInteger(next) && next >= 0 && next <= 1000), '额度须为 0–1000 的整数，或 null 恢复默认。')
    const client = await db.connect()
    try {
      await client.query('BEGIN')
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['recovery-quota:' + cfg.owner])
      const old = (await client.query('SELECT monthly_limit FROM recovery_quota_overrides WHERE owner_id=$1', [cfg.owner])).rows[0]?.monthly_limit ?? null
      if (next === null) await client.query('DELETE FROM recovery_quota_overrides WHERE owner_id=$1', [cfg.owner])
      else await client.query(
        `INSERT INTO recovery_quota_overrides(owner_id,monthly_limit,updated_by) VALUES($1,$2,$3)
         ON CONFLICT(owner_id) DO UPDATE SET monthly_limit=$2,updated_by=$3,updated_at=now()`, [cfg.owner, next, String(auth.username || 'admin')])
      await client.query('INSERT INTO recovery_quota_audit(owner_id,old_limit,new_limit,actor) VALUES($1,$2,$3,$4)', [cfg.owner, old, next, String(auth.username || 'admin')])
      await client.query('COMMIT')
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {})
      throw e
    } finally {
      client.release()
    }
    return { owner: cfg.owner, username: cfg.username, ...(await usage(cfg)), default: cfg.monthlyQuota }
  }
  requireThat(false, '不支持此请求。')
}

function parseHostForProtocol(hostHeader, protocol) {
  if (typeof hostHeader !== 'string') return null
  const raw = hostHeader.trim()
  if (!raw || raw.endsWith(':') || /[\s/@?#\\]/.test(raw)) return null
  try {
    const parsed = new URL(`${protocol}//${raw}`)
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null
    const defaultPort = protocol === 'https:' ? '443' : '80'
    return {
      hostname: parsed.hostname.toLowerCase(),
      port: parsed.port || defaultPort,
    }
  } catch {
    return null
  }
}

export function isAllowedRecoveryOrigin(originHeader, hostHeader) {
  if (originHeader === undefined || originHeader === null || originHeader === '') return true
  if (typeof originHeader !== 'string' || typeof hostHeader !== 'string') return false
  if (!/^https?:\/\/[^/?#\s]+$/i.test(originHeader)) return false
  let originUrl
  try {
    originUrl = new URL(originHeader)
  } catch {
    return false
  }
  if (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') return false
  if (originUrl.username || originUrl.password || originUrl.pathname !== '/' || originUrl.search || originUrl.hash) {
    return false
  }
  const defaultPort = originUrl.protocol === 'https:' ? '443' : '80'
  const originPort = originUrl.port || defaultPort
  const host = parseHostForProtocol(hostHeader, originUrl.protocol)
  if (!host) return false
  return originUrl.hostname.toLowerCase() === host.hostname && originPort === host.port
}

export async function recoveryRoute(req, res, db, token, readBody, json) {
  res.setHeader('Cache-Control', 'no-store')
  try {
    requireThat(
      req.method === 'POST' &&
        req.headers.authorization === 'Bearer ' + token &&
        token &&
        req.headers['content-type']?.split(';')[0] === 'application/json' &&
        isAllowedRecoveryOrigin(req.headers.origin, req.headers.host) &&
        !req.apiKeyKind,
    )
    const auth = { id: req.panelUserId, username: req.panelUser, role: req.panelRole, token }
    const body = await readBody(req, 4096)
    if (body.action === 'kb_graph_data') {
      requireThat(
        (auth.role === 'admin' || auth.role === 'user') && auth.token?.startsWith('kin-panel-'),
        '请先登录控制台后查看本体知识图谱。',
      )
      return json(res, 200, getActiveKbGraphData(currentPolicy()))
    }
    // Administrators manage tenants/quotas and may inspect tenants read-only; tenants access only their own scope.
    const result = req.panelRole === 'admin'
      ? await runAdmin(db, auth, body)
      : await runRecovery(db, tenantConfig(auth.id, auth.username), auth, body)
    return json(res, 200, result)
  } catch (e) {
    return json(res, e instanceof Denied ? 403 : 503, {
      error: e instanceof Denied ? e.message : '暂时无法核验，请刷新设备状态后再试。',
    })
  }
}
