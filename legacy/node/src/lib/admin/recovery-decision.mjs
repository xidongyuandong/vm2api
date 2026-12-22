import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const dir=dirname(fileURLToPath(import.meta.url))
const read=name=>readFileSync(resolve(dir,name),'utf8')
const sha=data=>createHash('sha256').update(data).digest('hex')
const signals='conflict success session device exact similar tool local structured policy weak billing auth rate timeout protocol'.split(' ')
const stages='conflict success session_block device_block exact_replay similar_replay tool_block local upstream_refusal gateway_refusal upstream_refusal_unverified billing auth rate_limit timeout protocol'.split(' ')
const fallback=signals.map((key,i)=>({stage:stages[i],any:[key]}))
export const localStages=new Set(stages.slice(2,8))
export const refusalStages=new Set(stages.slice(8,11))

// Read only signed-off local files. Never import the risk engine or replay an action.
export function branchStatus(branch,files){
  if(!branch?.files?.length)return 'unknown'
  let unknown=false
  for(const path of branch.files){
    if(!files[path]||!branch.file_sha256?.[path])unknown=true
    else if(files[path]!==branch.file_sha256[path])return 'changed'
  }
  return unknown?'unknown':'matched'
}
export function verifyNative(table,ms=Date.now()){
  return table?.schema==='vm2api-native-decisions-v1'&&table.version==='1.2.0'&&table.native_version==='v2.0.186'&&
    table.withdrawn===false&&Date.parse(table.expires_at)>ms&&table.rules?.length===signals.length&&
    table.rules.every((r,i)=>r.stage===stages[i]&&r.any?.length===1&&r.any[0]===signals[i])&&
    table.branches?.length===10&&new Set(table.branches.map(b=>b.id)).size===10
}
function loadMapping(){
  try{
    const manifest=JSON.parse(read('recovery-manifest.json'))
    const bytes=read('recovery-ontology.json')
    if(sha(bytes)!==manifest.sha256)return null
    const bundle=JSON.parse(bytes),table=bundle.native
    if(bundle.version!==manifest.version||!['vm2api-recovery-v4','vm2api-recovery-v5'].includes(bundle.schema)||!verifyNative(table))return null
    const release=JSON.parse(read('recovery-native-version.json'))
    const files={}
    for(const path of Object.keys(release.files)){
      if(!/^src\/(?:[\w-]+\/)*[\w-]+\.mjs$/.test(path))continue
      try{files[path]=sha(readFileSync(resolve(dir,'../../..',path)))}catch{}
    }
    return {table,expires:Math.min(Date.parse(manifest.expiresAt),Date.parse(table.expires_at)),versions:Object.fromEntries(table.branches.map(b=>[b.id,branchStatus(b,files)]))}
  }catch{return null}
}
const loaded=loadMapping()
export function mappingStatus(ms=Date.now()){
 return loaded?.expires>ms?{version:loaded.table.version,branches:loaded.versions}:null
}
const lower=x=>String(x||'').toLowerCase()
const policyReasons=new Set(['upstream:usage_policy','upstream:unable_to_respond','upstream:api_error_refusal','upstream:flagged_session','upstream:configured_policy','usage_policy','unable_to_respond'])
export function classify(row,attempts=row.attempts||[],ms=Date.now()){
  const flags=new Set(),add=k=>flags.add(k)
  const state=lower(row.final_state),via=lower(row.via),code=lower(row.error_code)
  const reason=lower(row.reason),bucket=lower(row.risk_bucket)
  const how=lower(row.intercept_kind)
  const kind=how==='block'?lower(row.intercept_keyword):how
  const linked=attempts.filter(x=>x&&(!x.request_id||x.request_id===row.request_id)).sort((a,b)=>a.attempt_no-b.attempt_no)
  const last=linked.at(-1),n=row.attempt_count
  const out=Number(n)>0||linked.length>0||row.attempt_seen===true
  const ok=['verified','success','done','completed'].includes(state)||(!state&&['success','completed'].includes(last?.terminal_state))
  const status=Number(row.upstream_status||row.status||0)
  if(row.conflict||n===0&&out||linked.length>1&&new Set(linked.map(x=>x.attempt_no)).size!==linked.length)add('conflict')
  if(ok)add('success')
  if(['refusal_session','session_block'].includes(state)||kind==='session'||code==='session_block')add('session')
  if(['refusal_device','device_block'].includes(state)||kind==='device'||code==='device_block')add('device')
  if(['refusal_guard','refusal_exact'].includes(state)||kind==='exact')add('exact')
  if(state==='refusal_similar'||kind==='similar'||reason==='refusal_similar'&&n===0)add('similar')
  if(code==='risk_tool_blocked'||kind==='tool')add('tool')
  // The response mapper also emits refusal_guard after a real outbound response.
  if((code==='refusal_guard'&&n===0)||['policy_blocked','system_prompt_rewrite_blocked','distill_blocked'].includes(code)||
     ['refusal-guard','jev-intercept'].includes(via)||kind==='local'||how==='block'&&['refusal','jev','hard-regex'].includes(row.intercept_by))add('local')
  const local=['session','device','exact','similar','tool','local'].some(k=>flags.has(k))
  if(local&&out&&!ok)add('conflict')
  const proof=last?.provider_request_id||last?.provider_seen||row.has_provider
  const stop=row.stop_reason==='refusal'
  if(out&&proof&&((last?.stop_reason==='refusal'&&last.attempt_no===n)||(stop&&Number(n)===1&&linked.length<=1)))add('structured')
  if(out&&(bucket==='policy'||bucket==='policy_suspect'||policyReasons.has(reason)||row.policy_text===true||row.gateway_refusal===true))add('policy')
  if(stop||['content_filter_refusal','model_refusal','content_filter','policy_refusal','usage_policy','refusal'].includes(code))add('weak')
  if(['billing','third_party'].includes(bucket)||['billing_error','credit_balance_too_low','insufficient_quota'].includes(code))add('billing')
  if([401,403].includes(status)||['auth','auth_suspect'].includes(bucket))add('auth')
  if(status===429||['rate','rate_limit'].includes(bucket))add('rate')
  if([408,504].includes(status)||bucket==='timeout'||['timeout','upstream_timeout'].includes(code)||state==='upstream_timeout')add('timeout')
  if([400,422].includes(status)||['protocol','request'].includes(bucket))add('protocol')
  const table=loaded?.expires>ms?loaded.table:null
  const rule=(table?.rules||fallback).find(r=>r.any.some(s=>flags.has(s)))
  return {stage:rule?.stage||'unknown',rule:rule?.id||null,provider:flags.has('structured'),out}
}

export function linkEffects(row){
 const effects=[]
 if(row.device_source)effects.push('设备台账指向本次请求。'+(row.device_expired?'这条设备限制已到期。':''))
 if(row.session_source||row.scoped_session_source)effects.push('原会话有独立的限制记录。设备解封不会解除会话限制。')
 if(row.cache_source)effects.push('网关保留了这次拒答的匹配记录。')
 if(Number.isSafeInteger(row.violations)&&row.device_source)effects.push('台账显示设备累计 '+row.violations+' 次，设备锁命中 '+Number(row.hit_count||0)+' 次。两项分开统计。')
 if(row.local_hits>0)effects.push('在该设备限制期间，同一设备有 '+row.local_hits+' 次本地拦截，其中会话 '+row.session_hits+' 次、设备 '+row.device_hits+' 次。')
 return effects
}
