import { compareSuccesses } from './recovery-episode.mjs'
import { archive, mac, scope } from './recovery-evidence.mjs'
import { classify, linkEffects, localStages } from './recovery-decision.mjs'
import { readFacts, responseFacts } from './recovery-native-evidence.mjs'
import { compareUnits, extractUnits, pairCalls, projectBlock } from './recovery-content.mjs'
import { backgroundTemplateKind, extractDiagnostics4d } from './recovery-diagnostics-4d.mjs'

function isSubagentBody(body){
 if(!body||typeof body!=='object')return false
 const s=body.system
 const txt=typeof s==='string'?s:Array.isArray(s)?s.map(x=>typeof x==='string'?x:x?.text||'').join('\n'):''
 return /cc_is_subagent=true/.test(txt)
}
function lastUserTextOf(body){
 const ms=Array.isArray(body?.messages)?body.messages:[]
 for(let i=ms.length-1;i>=0;i--){
   const m=ms[i]
   if(m?.role!=='user')continue
   if(typeof m.content==='string')return m.content
   if(Array.isArray(m.content))return m.content.filter(b=>b?.type==='text'&&typeof b.text==='string').map(b=>b.text).join('\n')
   return ''
 }
 return ''
}

const labels={missing:'正文未留存',expired:'正文超过留存范围',unavailable:'正文暂不可读',ambiguous:'归档不唯一',
 integrity_failed:'材料校验失败',scope_mismatch:'归档归属或时间不一致',direction_mismatch:'归档方向不一致',truncated:'正文被截断'}
const titles={text:'消息',tool_result:'工具返回',tool_use:'工具调用',image:'图像',document:'附件',tool_definition:'工具定义'}
const safeModel=m=>/^claude-(?:opus|sonnet|haiku|test)(?:-[0-9.]+)*$/i.test(m||'')?m:'型号未核实'
const day=86400000
function getValue(body,path) {
 const m=/^messages\[(\d+)\]\.content\[(\d+)\]$/.exec(path)
 if(!m)return
 const value=body.messages[m[1]]?.content
 return Array.isArray(value)?value[m[2]]:value
}
const modelKey=r=>r.final_account_id||r.account_id
function validStepTiming(prev,now){
 const raw=now.duration_ms
 const duration=typeof raw==='string'&&/^(?:0|[1-9][0-9]{0,15})$/.test(raw)?Number(raw):raw
 return Number.isSafeInteger(duration) && duration>=0 && Date.parse(now.created_at)-duration>=Date.parse(prev.created_at)
}
function comparable(prev,now,inboundOnly=false,allowSameAccountModelSwitch=false){
 // node-postgres returns int8 as text. Never coerce a missing duration to zero.
 return !!(prev && prev.final_state==='verified' && now.attempt_count===1 && prev.attempt_count===1 &&
    prev.outbound_session_id && now.outbound_session_id && (inboundOnly||prev.outbound_session_id===now.outbound_session_id) &&
    now.upstream_model && prev.upstream_model && (allowSameAccountModelSwitch||now.upstream_model===prev.upstream_model) &&
    modelKey(now) && modelKey(now)!==now.vm_id && modelKey(prev)!==prev.vm_id && modelKey(now)===modelKey(prev) &&
    validStepTiming(prev,now))
}
async function readSide(db,cfg,row,ms,snapshots,attempts,signal){
 signal.throwIfAborted()
 const stale=!Number.isFinite(Date.parse(row.created_at)) || Date.parse(row.created_at)<ms-7*day
 const kind=row.final_state==='verified'?'session_snapshot':'refusal'
 const record=stale?{state:'expired'}:await archive(db,cfg,row,kind,true)
 const snap=snapshots.get(row.request_id)
 const final=Array.isArray(snap)?snap:snap?.final
 const reported=Array.isArray(final)&&final.length?final:snap?.worker?.blocks
 const target=Array.isArray(final)&&final.length?'outbound':'worker'
 const hashes=new Map()
 if(Array.isArray(reported)&&row.attempt_count===1)for(const b of reported)
   if(b&&typeof b.path==='string')hashes.set(b.path,hashes.has(b.path)?null:b.hash)
 const entry=record.entry
 const blocks=[]
 for(const b of entry?.blocks||[]){
   // Never read or display private reasoning or system instructions. Only their
   // position is needed to explain why an input is not part of the review.
   const {type,role}=b.info, matched=hashes.get(b.path)===b.hash
   const value=['text','tool_use','tool_result'].includes(type)&&role!=='system'?getValue(entry.body,b.path):undefined
   blocks.push({id:'b'+blocks.length,path:b.path,role,type,hash:b.hash,value,matched,layer:matched?target:'inbound',change:'unknown',peer:''})
 }
 pairCalls(blocks)
 let textBudget=1500000, rowBudget=24000
 for(const b of blocks){
   signal.throwIfAborted()
   const unit=extractUnits(b)
   if(unit.lines.length>rowBudget||(unit.chars||0)>textBudget){
     Object.assign(b,{origin:unit.origin,limited:true,lines:[],materialType:'unknown',valuesPresent:null})
   }else{
     Object.assign(b,unit);rowBudget-=unit.lines.length;textBudget-=unit.chars||0
   }
   delete b.value
 }
 const matched=blocks.filter(b=>b.matched).length
 const source=!entry?'unknown':matched&&matched===blocks.length?target:'inbound'
 const status=entry?'入站归档 · '+blocks.length+' 块，'+(target==='worker'?'执行器':'发送端')+'同位置核对 '+matched+' 块':labels[record.state]||'记录不可用'
 return {row,blocks,rawEntry:entry||null,state:record.state,digest:entry?.digest||record.state,source,status,matched,target,
   response:responseFacts(row,entry,attempts.filter(a=>a.request_id===row.request_id))}
}
function describe(b){
 const type=titles[b.type]?b.type:'other'
 const actor=b.role==='user'?'用户消息':b.role==='assistant'?'助手公开回复':'系统附加'
 const title=b.role==='system'?'系统或工具定义':type==='text'?(b.origin==='quoted_context'?'引用或自动附加':actor):
  (titles[type]||'非公开或不可读块')+(b.tool?' · '+b.tool:'')
 const state=b.limited?'超出审阅范围':b.hidden?'内容不展示':b.layer==='outbound'?'发送端同位置已核对':b.layer==='worker'?'执行器同位置已核对':'仅入站可见'
 return {id:b.id,path:b.path,role:b.role,type,title,state,change:b.change,lines:b.lines.length,
   matched:b.matched,paired:b.paired,peer:b.peer}
}
function publicSide(s){
 if(!s)return null
 return {time:s.row.created_at,step:s.row.step,model:safeModel(s.row.model),source:s.source,status:s.status,
   response:s.response,blocks:s.blocks.map(describe)}
}
function align(prev,cur) {
 // Both sides derive from verified inbound bodies. Confirm stronger layers per block.
 const before=new Map(prev.blocks.map(b=>[b.path,b]))
 const left=new Map()
 function pair(a,b,change){a.peer=b.id;b.peer=a.id;a.change=b.change=change;before.delete(a.path)}
 for(const b of cur.blocks){
   const a=before.get(b.path)
   if(a?.hash===b.hash)pair(a,b,'same')
 }
 for(const a of before.values()){
   if(!left.has(a.hash))left.set(a.hash,[])
   left.get(a.hash).push(a)
 }
 for(const b of cur.blocks.filter(b=>!b.peer)){
   const a=left.get(b.hash)?.shift()
   if(a)pair(a,b,'moved')
 }
 for(const b of cur.blocks.filter(b=>!b.peer)){
   const a=before.get(b.path)
   if(a)pair(a,b,'changed')
   else b.change='added'
 }
 for(const a of before.values())a.change='removed'
 const texts=prev.blocks.filter(b=>!b.hidden&&!b.limited&&b.type!=='tool_use').flatMap(b=>b.lines.filter((_,i)=>!b.attached?.has(i)))
 const compare=compareUnits(texts.length?texts:null)
 const priorResults=new Set(prev.blocks.filter(b=>b.type==='tool_result'&&b.lines.length&&!b.limited).map(b=>JSON.stringify(b.lines)))
 for(const b of cur.blocks){
    b.compare=compare
    if(b.type==='tool_result'&&b.lines.length)b.sameMaterial=priorResults.has(JSON.stringify(b.lines))
 }
}
const selection=`SELECT request_id,user_id,api_key_id,session_id,inbound_device_id,created_at,model,
 upstream_model,outbound_session_id,final_account_id,account_id,vm_id,final_state,attempt_count,stop_reason,duration_ms,
 input_tokens,output_tokens,cache_read_tokens,cache_creation_tokens,first_token_ms
 FROM usage_logs WHERE user_id=$1 AND api_key_id=$2 AND inbound_device_id IS NOT DISTINCT FROM $3
 AND session_id IS NOT DISTINCT FROM $4`

async function loadAgedOutStepRow(db,cfg,anchor){
 const {rows}=await db.query('SELECT request_id,summary_json FROM refusal_evidence_logs WHERE request_id=$1 LIMIT 2',[anchor.request_id])
 if(rows.length!==1||!rows[0].summary_json)return null
 try{
   const sum=typeof rows[0].summary_json==='string'?JSON.parse(rows[0].summary_json):rows[0].summary_json
   const created=String(sum.created_at||sum.ts||'')
   if(sum.user_id!==cfg.owner||sum.api_key_id!==anchor.api_key_id||sum.request_id!==anchor.request_id||created!==anchor.created_at)return null
   return {
     request_id:anchor.request_id,user_id:cfg.owner,api_key_id:anchor.api_key_id,
     session_id:String(sum.session_id||''),inbound_device_id:String(sum.inbound_device_id||''),
     created_at:created,model:String(sum.model||sum.requested_model||'claude-opus-4-6'),
     upstream_model:String(sum.upstream_model||sum.model||'claude-opus-4-6'),
     outbound_session_id:String(sum.outbound_session_id||sum.session_id||''),
     final_account_id:String(sum.final_account_id||sum.account_id||''),
     account_id:String(sum.account_id||''),vm_id:String(sum.vm_id||''),
     final_state:String(sum.final_state||'rejected'),
     attempt_count:Number.isSafeInteger(Number(sum.attempt_count))?Number(sum.attempt_count):1,
     stop_reason:sum.stop_reason??null,duration_ms:sum.duration_ms??null,
     input_tokens:sum.input_tokens??null,output_tokens:sum.output_tokens??null,
     cache_read_tokens:sum.cache_read_tokens??null,cache_creation_tokens:sum.cache_creation_tokens??null,
     first_token_ms:sum.first_token_ms??null,
     _agedOutUsageLog:true,
   }
 }catch{return null}
}

// The current request is always anchored independently. A missing previous row cannot hide it.
export async function readStep(db,cfg,anchor,ms,signal=AbortSignal.timeout(5000)) {
 const args=[cfg.owner,anchor.api_key_id,anchor.inbound_device_id,anchor.session_id]
 const facts=await readFacts(db,cfg,anchor,ms)
 if(!facts)return null
 let now=(await db.query(selection+' AND created_at=$5 AND request_id=$6 LIMIT 2',[...args,anchor.created_at,anchor.request_id])).rows
 if(now.length!==1){
   const recovered=await loadAgedOutStepRow(db,cfg,anchor)
   if(!recovered)return null
   now=[recovered]
 }
 const row={...now[0],...facts}
 const decision=classify(row,[],ms)
 const dated=[...args,row.created_at]
 const gaps=[]
 if(row._agedOutUsageLog)gaps.push('源请求已超过用量日志留存期，已从网关拒答证据台账恢复事件元数据（不影响设备自助解封）。')
 let prior=null,success=null
 const inSeries=!row._agedOutUsageLog&&row.inbound_device_id&&row.session_id&&row.attempt_count!==0
 if(inSeries){
   const range=selection+' AND created_at<=$5 AND (attempt_count IS NULL OR attempt_count<>0)'
   const {rows}=await db.query(`WITH s AS (`+range+`)
     SELECT *,count(*) OVER() AS n FROM s ORDER BY created_at DESC,request_id DESC LIMIT 3`,dated)
   if(rows[0]?.request_id===row.request_id&&rows[1]?.created_at!==row.created_at){
     row.step=Number(rows[0].n)
     let candidate=null
     if(rows[1]&&rows[1].created_at!==rows[2]?.created_at)candidate={...rows[1],step:row.step-1}
     // Root session_id is shared by the main agent and every cc_is_subagent thread. Prefer the previous
     // step of the same outbound thread so a subagent's first turn is never paired with its parent.
     if(row.outbound_session_id){
       const {rows:same}=await db.query(`WITH s AS (`+range+`), numbered AS (
         SELECT *,row_number() OVER (ORDER BY created_at,request_id) AS rn FROM s)
         SELECT * FROM numbered WHERE created_at<$5 AND outbound_session_id=$6
         ORDER BY created_at DESC,request_id DESC LIMIT 2`,[...dated,row.outbound_session_id])
       if(same[0]&&same[0].created_at!==same[1]?.created_at)candidate={...same[0],step:Number(same[0].rn)}
     }
     if(candidate){
       prior=candidate
       if(prior.final_state==='verified')success=prior
       else if(row.outbound_session_id){
         const {rows:ok}=await db.query(`WITH s AS (`+range+`), numbered AS (
           SELECT *,count(*) over(order by created_at) n FROM s)
           SELECT * FROM numbered WHERE created_at<$5 AND final_state='verified' AND outbound_session_id=$6
           ORDER BY created_at DESC LIMIT 2`,[...dated,row.outbound_session_id])
         if(ok.length&&ok[0].created_at!==ok[1]?.created_at&&comparable(ok[0],row))success={...ok[0],step:Number(ok[0].n)}
       }
     }
   }
 }
 // A local block never reaches the provider, but its tail can still be read against the last verified step
 // of the same session (diagnostics only; never shown as the comparable previous step).
 let diagPrior=null
 if(!prior&&!row._agedOutUsageLog&&row.attempt_count===0&&row.inbound_device_id&&row.session_id){
   const {rows:base}=await db.query(selection+` AND created_at<$5 AND final_state='verified' AND attempt_count=1
     ORDER BY created_at DESC,request_id DESC LIMIT 1`,dated)
   if(base[0])diagPrior=base[0]
 }
 const crossed=!!prior&&(!row.outbound_session_id||row.outbound_session_id!==prior.outbound_session_id)
 const modelSwitchedSameAccount=!!prior&&row.upstream_model&&prior.upstream_model&&row.upstream_model!==prior.upstream_model&&prior.outbound_session_id===row.outbound_session_id&&comparable(prior,row,true,true)
 if(crossed&&(!comparable(prior,row,true,true)||row.conflict)){
   prior=null;success=null;gaps.push('出站会话或可比条件不足，未展开上一步。')
 }
 if(!prior)gaps.push('缺少可核实的紧邻步骤，仅核对本次材料。')
 const ids=[...new Set([row,prior,success].filter(Boolean).map(r=>r.request_id))]
 const snapshots=new Map()
 const snapRows=(await db.query(`SELECT request_id,scope_hash,snapshot-'points' AS snapshot FROM recovery_blocks
   WHERE request_id=ANY($1) AND created_at>=now()-interval '7 days' AND pg_column_size(snapshot)<1048576`,[ids])).rows
 for(const s of snapRows){
   const owner=[row,prior,success].find(r=>r?.request_id===s.request_id)
   if(owner&&s.scope_hash===scope(cfg,owner))snapshots.set(s.request_id,s.snapshot)
 }
 const attempts=(await db.query('SELECT request_id,attempt_no,upstream_status FROM request_attempts WHERE request_id=ANY($1) ORDER BY attempt_no LIMIT 60',[ids])).rows
 const read=r=>readSide(db,cfg,r,ms,snapshots,attempts,signal)
 const current=await read(row),previous=prior?await read(prior):null
 const diagPrev=diagPrior?await read(diagPrior):null
 const good=success===prior?previous:success?await read(success):null
 signal.throwIfAborted()
 const unrelatedCrossThread=Boolean(crossed&&previous&&(
   isSubagentBody(current.rawEntry?.body)||
   Boolean(backgroundTemplateKind(lastUserTextOf(current.rawEntry?.body)))||
   (previous.rawEntry?.body?.messages?.length&&current.rawEntry?.body?.messages?.length<previous.rawEntry.body.messages.length)
 ))
 const viewPrevious=unrelatedCrossThread?null:previous
 const canCompare=Boolean(!unrelatedCrossThread&&comparable(prior,row)&&viewPrevious?.blocks.length&&current.blocks.length&&!row.conflict)
 const inboundOnly=Boolean(!unrelatedCrossThread&&!canCompare&&(crossed||modelSwitchedSameAccount)&&viewPrevious?.blocks.length&&current.blocks.length&&comparable(prior,row,true,true)&&!row.conflict)
 if(unrelatedCrossThread){
   gaps.push('本步属独立子代理或客户端后台模板线程，未与主会话历史步骤做跨线程块对齐。')
 }else if(inboundOnly){
   if(modelSwitchedSameAccount)gaps.push('检测到同账号会话中途切换模型（'+safeModel(prior.upstream_model)+' → '+safeModel(row.upstream_model)+'），仅比较已核验的入站归档。')
   else gaps.push('出站会话发生变化。仅比较已核验的入站归档，不能据此判断 Claude 实收内容。')
   align(viewPrevious,current)
 }else if(canCompare)align(viewPrevious,current)
 else if(viewPrevious)gaps.push('相邻材料或可比条件不完整，只能分别阅读，不能确认新增内容。')
 if(current.state!=='verified')gaps.push('本步 · '+current.status)
 if(viewPrevious&&viewPrevious.state!=='verified')gaps.push('上一步 · '+viewPrevious.status)
 if(current.target!=='outbound'||!current.matched)gaps.push('最终发送内容未核实，不能推断提供方实收。')
 if(row.attempt_count>1)gaps.push('多次尝试分别列出，入站内容不能归给其中某次。')
 const diagnostics4d=extractDiagnostics4d({
   prevRow:prior||diagPrior,curRow:row,prevEntry:previous?.rawEntry||diagPrev?.rawEntry||null,curEntry:current.rawEntry||null,
   facts,stage:decision.stage,
 })
 for(const line of diagnostics4d.agentGapDigest||[])if(!gaps.includes(line))gaps.push(line)
 delete current.rawEntry
 if(previous)delete previous.rawEntry
 if(diagPrev)delete diagPrev.rawEntry
 if(good&&good!==previous)delete good.rawEntry
 const aliases=new Map()
 for(const s of new Set([viewPrevious,current,good]))if(s)for(const b of s.blocks)for(const line of b.lines){
    if(line.length<=8192&&!aliases.has(line.trim()))aliases.set(line.trim(),aliases.size+1)
 }
 const version=mac(cfg,['step-v2',scope(cfg,row),decision.stage,canCompare,inboundOnly,...[current,viewPrevious,good].map(s=>s&&
    [s.row.request_id,s.row.created_at,s.row.step,s.row.attempt_count,s.target,s.digest,s.response,s.blocks.map(b=>[b.path,b.layer,b.change])])]).slice(0,32)
 const actions=linkEffects(row)
 if(localStages.has(decision.stage))actions.unshift('本次为本地命中，不根据被拦下的请求推断原始拒答。')
 const index={version,stage:decision.stage,current:publicSide(current),previous:publicSide(viewPrevious),
    success:publicSide(good),gaps,inboundOnly,comparable:canCompare,actions,diagnostics4d}
 return {index,current,previous:viewPrevious,success:good,aliases,source:facts.source?.request_id}
}

// Only the Agent view reads the bounded sample. A tag match never means identical material.
export async function compareStepSuccesses(pool,cfg,view) {
 const current=view.current
 const findings=current.blocks.filter(b=>b.matched&&b.lines.length&&['added','changed'].includes(b.change))
   .map(b=>({path:b.path,action:b.change,expectedHash:b.hash}))
 if(!view.index.comparable||!findings.length)return
 const result=await compareSuccesses(pool,cfg,current.row,{source:current.target,coverage:{comparable:true},findings})
 if(result.state!=='checked')return
 for(const m of result.byPath){
   const b=current.blocks.find(x=>x.path===m.path)
   b.controls={checked:result.checked,tagMatches:m.similar,blockMatches:m.matches,
      previousMaterialMatch:b.type==='tool_result'&&!b.limited?b.sameMaterial??null:null,limited:result.limited}
 }
}
export function pageLines(view,body) {
 if(body.version!==view.index.version||!['current','previous','success'].includes(body.side))return null
 const b=view[body.side]?.blocks.find(x=>x.id===body.block)
 if(!b||!Number.isSafeInteger(body.offset)||body.offset<0||body.offset>=Math.max(1,b.lines.length))return null
 return {version:view.index.version,...projectBlock(b,body.offset,view.aliases)}
}
