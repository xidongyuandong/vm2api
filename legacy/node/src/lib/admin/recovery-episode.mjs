import {classify,localStages,refusalStages} from './recovery-decision.mjs'
import { createHash, randomUUID } from 'node:crypto'
import { mac, scope, previousRequest } from './recovery-evidence.mjs'
import { findCounterexamples,snapshotContent } from './recovery-refusals.mjs'

export const digest = v => createHash('sha256').update(v).digest('hex')
export const eventRef = (cfg,r) => mac(cfg,['event-v2',scope(cfg,r),r.device_id,r.original?.first_seen_at])
export const keyRef = (cfg,id) => mac(cfg,['key',cfg.owner,id])
export const canWrite = cfg => cfg.writes === true && cfg.episodeWrites === true
export async function resolveScope(db,cfg,ms) {
  const {rows}=await db.query(`SELECT k.id,k.name,k.expires_at FROM users u JOIN api_keys k ON k.user_id=u.id
    WHERE u.id=$1 AND u.username=$2 AND u.status='active' AND u.role='user' AND u.deleted_at IS NULL
      AND k.status='active' AND k.deleted_at IS NULL ORDER BY k.id`,[cfg.owner,cfg.username])
  return rows.filter(k=>(!k.expires_at||Date.parse(k.expires_at)>ms) &&
    (cfg.diagnoseKeys===undefined || (Array.isArray(cfg.diagnoseKeys)&&cfg.diagnoseKeys.includes(k.id))))
}
// Short-lived locators carry no permission. Recheck the owner and key on every read.
const links=new Map()
export function link(cfg, requestId, ms) {
  const ref=randomUUID()
  if(links.size>=4096) links.delete(links.keys().next().value)
  links.set(ref,{owner:cfg.owner,requestId,expires:ms+900000})
  return ref
}
export async function resolveEpisode(db,cfg,keys,list,ref,ms) {
  const direct=list.find(x=>x.view.ref===ref)
  if(direct)return direct
  const saved=links.get(ref)
  if(!saved||saved.owner!==cfg.owner||saved.expires<=ms)return null
  const item=list.find(x=>x.r.request_id===saved.requestId)
  if(item)return {...item,view:{...item.view,ref,canonicalRef:item.view.ref}}
  const {rows}=await db.query(`SELECT request_id,user_id,api_key_id,session_id,inbound_device_id,created_at,
    attempt_count,final_state,model,stop_reason,error_code,status,upstream_status FROM usage_logs WHERE user_id=$1 AND request_id=$2
    AND api_key_id=ANY($3::text[]) LIMIT 2`,[cfg.owner,saved.requestId,keys.map(k=>k.id)])
  if(rows.length!==1)return null
  const r=rows[0]
  const current=list.find(x=>x.r.inbound_device_id===r.inbound_device_id&&x.view.active)
  const st=classify(r).stage
  const reason=st==='timeout'?'网关等待上游响应超时（HTTP 504），未触发风控设备锁，无需解封。':
    st==='rate_limit'?'请求触发速率或配额限流（HTTP 429），未触发风控设备锁，无需解封。':
    st==='auth'||st==='billing'?'请求触发认证或计费资格限制，未触发风控设备锁，无需解封。':
    st==='success'?'该历史请求已正常完成，未触发风控设备锁。':
    r.attempt_count===0?'本次未出站（网关本地拦截），缺少可唯一关联的设备锁。':
    r.stop_reason==='refusal'?'本轮有拒答停止信号，未关联设备锁。':'历史请求，未关联可核实的设备锁。'
  return {r,view:{ref,active:null,eligible:false,at:r.created_at,stage:st,
    replacement:!!current,replacementRef:current?current.view.ref:null,replacementEligible:current?current.view.eligible:false,
    keyName:keys.find(k=>k.id===r.api_key_id)?.name,reason}}
}
export async function readState(db,cfg,item,q,ms) {
  const {r,view}=item
  const sk='risk:'+digest(JSON.stringify(['user:'+cfg.owner,'session',r.session_id]))
  const asOf=new Date(ms).toISOString()
  const {rows:[s]}=await db.query(`SELECT EXISTS(
    SELECT 1 FROM refusal_device_blocks WHERE subject_kind='session' AND device_id=$1
      AND (expires_at IS NULL OR expires_at::timestamptz>$3::timestamptz)
    UNION ALL SELECT 1 FROM refusal_session_blocks WHERE session_id=$2) AS locked`,[sk,r.session_id,asOf])
  const timeline=[{at:r.created_at,stage:!r.original?'选中请求':r.attempt_count===0?'本地拦截':'网关记录的触发请求',count:1}]
  let observations=null
  if(r.original&&r.inbound_device_id){
    const until=r.expires_at||asOf
    const {rows}=await db.query(`SELECT final_state, count(*)::int AS n, min(created_at) AS first, max(created_at) AS last
      FROM usage_logs WHERE user_id=$1 AND api_key_id=$2 AND inbound_device_id=$3
      AND created_at>$4 AND created_at<=$5 AND
      ((attempt_count=0 AND final_state IN ('refusal_session','refusal_device') AND created_at<=$6
        AND (final_state='refusal_device' OR session_id=$7))
      OR (final_state='verified' AND attempt_count>0 AND created_at>$6 AND session_id<>$7 AND session_id<>''))
      GROUP BY final_state ORDER BY min(created_at)`,[cfg.owner,r.api_key_id,r.inbound_device_id,r.created_at,asOf,until,r.session_id])
    for(const x of rows){
      if(x.final_state==='verified') observations={successes:x.n,lastSuccess:x.last}
      timeline.push({at:x.first,count:x.n,stage:({refusal_session:'同会话拦截',refusal_device:'锁定期间设备拦截',verified:'到期后新会话成功'})[x.final_state]})
    }
  }
  return {...view,...q,asOf,...(cfg.stepReview===true?{stepReview:true,agentEnabled:cfg.analysisLocal?.isolatedLocal===true||!!cfg.analysisExternal,stage:view.stage||classify(r).stage,...(cfg.trajectoryReview===true?{trajectoryReview:true}:{})}:{}),eligible:view.eligible&&q.remaining>0,sessionLocked:r.session_id?s.locked:null,observations,timeline}
}

export async function compareSuccesses(db,cfg,r,report){
  const absent={state:'unchecked',checked:0,comparable:0,matches:0,similar:0,limit:50,limited:false}
  if(!report.coverage?.comparable||!['outbound','worker'].includes(report.source)||!report.findings?.length)return absent
  const {rows}=await db.query(`SELECT u.request_id,u.user_id,u.api_key_id,u.session_id,u.inbound_device_id,u.created_at,u.attempt_count,
    u.final_state,u.upstream_model,u.final_account_id,u.account_id,u.vm_id,b.scope_hash,b.snapshot-'points' AS snapshot
    FROM usage_logs u JOIN recovery_blocks b ON u.request_id=b.request_id
    WHERE u.user_id=$1 AND u.api_key_id=$2 AND u.inbound_device_id=$3 AND u.attempt_count=1
    AND b.created_at>=now()-interval '7 days' AND pg_column_size(b.snapshot)<262144
    AND (u.request_id=$4 OR (u.final_state='verified' AND u.created_at<$5))
    ORDER BY u.created_at DESC,u.request_id DESC LIMIT 52`,[cfg.owner,r.api_key_id,r.inbound_device_id,r.request_id,r.created_at])
  const sample=rows.slice(0,51).filter(x=>x.scope_hash===scope(cfg,x)).map(x=>({...x,...snapshotContent(x.snapshot,report.source)}))
  const target=sample.find(x=>x.request_id===r.request_id)
  if(!target?.blocks.length)return absent
  const results=[]
  for(const f of report.findings.filter(f=>['added','changed'].includes(f.action)).slice(0,24)){
    const block=target.blocks.find(b=>b.path===f.path)
    if(!block||f.expectedHash&&block.hash!==f.expectedHash)continue
    const m=findCounterexamples(target,sample,block.hash,{role:block.info.role,type:block.info.type,signals:f.newSignals??block.info.signals??[]})
    results.push({path:f.path,...m})
  }
  if(!results.length)return absent
  const exact=new Set(results.flatMap(x=>x.refs))
  const similar=new Set(results.flatMap(x=>x.similarRefs).filter(id=>!exact.has(id)))
  return {...absent,state:results[0].checked?'checked':'no_comparable',checked:results[0].checked,
    comparable:results[0].comparable,matches:exact.size,similar:similar.size,limited:rows.length>51||report.findings.length>24,
    byPath:results.map(m=>({path:m.path,matches:m.matches,similar:m.similar}))}
}

// The legacy evidence route exposes facts and source links, never a rule diagnosis.
export async function enrich(db,cfg,r,report,ms){
  if(cfg.diagnosisV3===false)return {...report,cases:[],diagnosisDisabled:true}
  const counterexamples=await compareSuccesses(db,cfg,r,report).catch(()=>({state:'unavailable'}))
  const stage=classify(r,[],ms).stage
  const id=localStages.has(stage)?r.source?.request_id:
    refusalStages.has(stage)&&report.coverage?.comparable&&report.previous?.verified?report[previousRequest]:null
  const sourceRef=id&&id!==r.request_id?link(cfg,id,ms):undefined
  return {...report,counterexamples,cases:[],diagnosis:{stage,native:{sourceRef},checks:[],ruleIds:[]}}
}
