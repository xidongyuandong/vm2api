import {archive,mac,scope} from './recovery-evidence.mjs'
import {classify,refusalStages} from './recovery-decision.mjs'
import {readFacts} from './recovery-native-evidence.mjs'
import {compareUnits,extractUnits,pairCalls,projectBlock} from './recovery-content.mjs'

const maxSteps=64, maxArchives=6, week=7*86400000
const location=/^messages\[(0|[1-9]\d{0,7})\]\.content\[(0|[1-9]\d{0,4})\]$/
const position=b=>Number(location.exec(b.path)[1])
const identity=b=>[b.path,b.info.role,b.info.type,b.hash].join('|')
const available=b=>location.test(b.path)&&['user','assistant'].includes(b.info.role)&&['text','tool_use','tool_result'].includes(b.info.type)
const faults={expired:'已超出核对时限',unavailable:'归档不可读',ambiguous:'归档不唯一',integrity_failed:'归档校验失败',
  scope_mismatch:'归档归属或时间不一致',direction_mismatch:'归档方向不一致',truncated:'归档截断',budget:'达到单次归档读取上限'}
const account=r=>r.final_account_id||r.account_id
const reliable=r=>r.attempt_count===1&&!r.conflict&&r.attempt_ok&&r.outbound_session_id&&r.upstream_model&&account(r)&&account(r)!==r.vm_id
const timed=r=>Number.isFinite(Date.parse(r.started_at))&&Date.parse(r.started_at)<=Date.parse(r.completed_at)&&
 Date.parse(r.completed_at)<=Date.parse(r.created_at)
function linked(a,b){
 return reliable(a)&&reliable(b)&&account(a)===account(b)&&a.upstream_model===b.upstream_model&&
    a.model===b.model&&a.outbound_session_id===b.outbound_session_id&&Date.parse(a.created_at)<Date.parse(b.created_at)
}

// Retain the absolute step numbers in the stored outbound sequence. Never join
// across an ambiguous boundary just because a still earlier row happens to fit.
async function sequence(db,cfg,anchor,ms){
 if(!anchor.inbound_device_id||!anchor.session_id||!anchor.api_key_id||anchor.user_id!==cfg.owner)return
 const facts=await readFacts(db,cfg,anchor,ms)
 if(!facts)return
 const stage=classify(facts,[],ms).stage
 if(!refusalStages.has(stage))return
 const {rows}=await db.query(`WITH recent AS (
   SELECT request_id,user_id,api_key_id,session_id,inbound_device_id,created_at,model,upstream_model,
     outbound_session_id,final_account_id,account_id,vm_id,final_state,attempt_count,stop_reason,duration_ms,
     count(*) OVER () AS n
   FROM usage_logs WHERE user_id=$1 AND api_key_id=$2 AND inbound_device_id=$3 AND session_id=$4
     AND created_at<=$5 AND (attempt_count IS NULL OR attempt_count<>0)
     AND EXISTS(SELECT 1 FROM users WHERE id=$1 AND username=$6 AND role='user' AND status='active' AND deleted_at IS NULL)
   ORDER BY created_at DESC,request_id DESC LIMIT $7)
   SELECT r.*, a.attempt_ok,a.started_at,a.completed_at,
     EXISTS(SELECT 1 FROM evidence_files e WHERE e.request_id=r.request_id AND
       e.kind=CASE WHEN r.final_state='verified' THEN 'session_snapshot' ELSE 'refusal' END) has_file
   FROM recent r CROSS JOIN LATERAL (
     SELECT count(*)=1 AND min(t.attempt_no)=1 attempt_ok,min(t.started_at) started_at,min(t.completed_at) completed_at
     FROM request_attempts t WHERE t.request_id=r.request_id
   ) a ORDER BY r.created_at DESC,r.request_id DESC`,
   [cfg.owner,anchor.api_key_id,anchor.inbound_device_id,anchor.session_id,anchor.created_at,cfg.username,maxSteps+1])
 if(rows[0]?.request_id!==anchor.request_id||Date.parse(rows[0].created_at)>ms||rows[0].created_at===rows[1]?.created_at)return
 const total=Number(rows[0].n), kept=[],gaps=[]
 for(const [i,r] of rows.entries()){
   if(i>=maxSteps){gaps.push('仅处理最近 64 步，更早步骤未读取。');break}
   if(!Number.isFinite(Date.parse(r.created_at))||Date.parse(r.created_at)<ms-week){
     gaps.push('超过七天的记录未读取。');break
   }
   if(i>0&&(!linked(r,kept.at(-1))||r.created_at===rows[i+1]?.created_at)){
     gaps.push('更早的记录存在出站边界、尝试次数或时间不确定，已停止串联。');break
   }
   kept.push({...r,step:total-i})
 }
 if(!kept.length)return
 if(!reliable(kept[0]))gaps.push('无法绑定一次明确出站，仅展示当步已验证的入站归档。')
 // Use true attempt times. A later completion need not depend on the previous one.
 // Exclude both sides of a cut from cross-window pairing and causal comparisons.
 let earliest=Infinity,segment=0
 for(const [i,r] of kept.entries()){
   if(i&&(!timed(r)||!timed(kept[i-1])||Date.parse(r.completed_at)>earliest)){
     const reason=timed(r)&&timed(kept[i-1])?'出站时间重叠':'出站起止不完整'
     const message='第 '+r.step+' 步与后续记录'+reason+'，仅按记录时间排列，不推断接续修改。'
     kept[i-1].breakBefore=message
     gaps.push(message);segment++
   }
   r.segment=segment
   earliest=timed(r)?Math.min(earliest,Date.parse(r.started_at)):-Infinity
   if(!timed(r))earliest=Infinity
 }
 return {rows:kept,total,gaps,stage}
}

// A missing worker position is not evidence of removal. An ambiguous or
// malformed digest invalidates the observation, including for reverse lookup.
function observation(snapshot){
 const final=Array.isArray(snapshot)?snapshot:snapshot?.final
 const outbound=Array.isArray(final)&&final.length>0
 const {start,blocks}=outbound?{start:0,blocks:final}:snapshot?.worker||{}
 if(!Number.isSafeInteger(start)||start<0||!Array.isArray(blocks)||!blocks.length||blocks.length>(outbound?2500:256))return
 const seen=new Set(),messages=new Map()
 for(const b of blocks){
   if(!b?.info||typeof b.path!=='string'||seen.has(b.path)||typeof b.hash!=='string'||!/^[a-f0-9]{64}$/.test(b.hash))return
   seen.add(b.path)
   if(outbound&&b.info.role==='system'&&/^(?:tools|system)\[\d+\]$/.test(b.path))continue
   const m=location.exec(b.path)
   if(!m||!['assistant','user','system'].includes(b.info.role)||!['tool_use','tool_result','text','other','image','document','thinking','redacted_thinking'].includes(b.info.type))return
   const n=Number(m[1])
   if(n<start||(!outbound&&n>=start+12)||Number(m[2])!==(messages.get(n)?.count||0))return
   if(messages.has(n)&&messages.get(n).role!==b.info.role)return
   messages.set(n,{count:Number(m[2])+1,role:b.info.role})
 }
 if(!messages.size||[...messages.keys()].some((n,i)=>n!==start+i)||(!outbound&&start>0&&messages.size!==12))return
 return {start,layer:outbound?'outbound':'worker',blocks:blocks.filter(available),omitted:blocks.filter(b=>location.test(b.path)&&!available(b)).length}
}

function entryValues(entry){
 const map=new Map()
 for(const b of entry?.blocks||[]){
   if(!available(b))continue
   const [,m,i]=location.exec(b.path),content=entry.body.messages[m].content
   map.set(identity(b),{b,value:Array.isArray(content)?content[i]:content})
 }
 return map
}
const gapText='缺少独立正文及可用的同位置核对记录。'
function makeFrame(r,record,obs,later,budget,signal){
 const direct=!!record.entry, failures=[], keyset=new Set(obs?.blocks.map(identity))
 const blocks=[],values=entryValues(record.entry)
 const list=direct?[...values.values()].map(x=>x.b):obs?.blocks||[]
 if(!direct&&record.state!=='missing')failures.push(faults[record.state]||'当前记录不可核实。')
 if(!obs)failures.push(direct?'仅有入站记录，未核实执行器或发送端内容。':gapText)
 for(const b of list){
   const id=identity(b)
   const found=direct?values.get(id):record.state==='missing'?later.get(id):null
   const source=direct?'direct':found?'recovered':'digest'
   blocks.push({id:'b'+blocks.length,path:b.path,role:b.info.role,type:b.info.type,hash:b.hash,
    value:found?.value,change:'unknown',layer:keyset.has(id)?obs.layer:'inbound',
    source,fromStep:direct?r.step:found?.step??null})
 }
 if(direct)for(const [key,v] of values)later.set(key,{value:v.value,step:r.step})
 pairCalls(blocks)
 for(const b of blocks){
   signal.throwIfAborted()
   const unit=extractUnits(b)
   delete b.value
   if(unit.lines.length>budget.lines||(unit.chars||0)>budget.chars){
     Object.assign(b,{origin:unit.origin,limited:true,lines:[],materialType:'unknown',valuesPresent:null})
   }else{
     Object.assign(b,unit)
     budget.lines-=unit.lines.length
     budget.chars-=unit.chars||0
   }
 }
 const unknown=blocks.filter(b=>b.source==='digest').length
 if(unknown)failures.push(unknown+' 个块仅有摘要，未找到可核实的同位置正文。')
 if(blocks.some(b=>b.limited))failures.push('部分内容超过审阅上限，未用于分析。')
 const omitted=direct?record.entry.blocks.filter(b=>location.test(b.path)&&!available(b)).length:obs?.omitted||0
 if(omitted)failures.push('仅列公开消息和工具记录，未展示其他类型的内容。')
 if(!direct&&obs?.start)failures.push('末尾窗口从消息 '+obs.start+' 起，更早位置未覆盖。')
 return {step:r.step,time:new Date(r.created_at).toISOString(),status:r.final_state==='verified'?'success':'other',
    direct,final:obs?.layer==='outbound',start:obs?.start??null,layer:obs?.layer,
    comparable:false,gaps:failures,blocks,delta:{added:0,changed:0,moved:0,removed:0,same:0,outside:0,unknown:0}}
}

// Diff only positions covered at both steps, on one common observation layer.
// Keep the initial baseline, omissions and ambiguous duplicates explicitly unknown.
function compareFrames(prev,cur){
 const direct=prev?.direct&&cur.direct
 const layer=prev?.layer&&prev.layer===cur.layer?cur.layer:null
 const lower=direct?0:Math.max(prev?.start??0,cur.start??0)
 const selected=b=>position(b)>=lower&&(direct||b.layer===layer)
 const before=prev?.blocks.filter(selected)||[],after=cur.blocks.filter(selected)
 const mismatch=f=>f?.blocks.some(b=>position(b)>=lower&&b.layer!==layer)
 if(!prev||(!direct&&(!layer||mismatch(prev)||mismatch(cur)))||!before.length||!after.length){
   cur.delta.unknown=cur.blocks.length
   cur.gaps.push(prev?'相邻步骤缺少同层对照，本步不判断增删。':'首个可读步骤没有更早对照。')
   return
 }
 cur.comparable=true
 cur.delta.outside=prev.blocks.length-before.length+cur.blocks.length-after.length
 const candidates=new Map(before.map(b=>[b.path,b]))
 for(const b of after){
   if(candidates.get(b.path)?.hash===b.hash){
     candidates.delete(b.path);b.change='same'
   }
 }
 const vacant=after.filter(b=>b.change==='unknown')
 const groups=blocks=>{
   const map=new Map()
   for(const b of blocks){
     const k=b.role+'|'+b.type+'|'+b.hash
     if(!map.has(k))map.set(k,[])
     map.get(k).push(b)
   }
   return map
 }
 const old=groups(candidates.values()),ambiguous=new Set()
 for(const [key,items] of groups(vacant)){
   const earlier=old.get(key)
   if(!earlier)continue
   if(earlier.length===1&&items.length===1){
     items[0].change='moved';candidates.delete(earlier[0].path)
   }else{
     for(const b of items)ambiguous.add(b)
     for(const b of earlier)candidates.delete(b.path)
   }
 }
 for(const b of vacant){
   if(b.change==='moved'||ambiguous.has(b))continue
   b.change=candidates.delete(b.path)?'changed':'added'
 }
 cur.delta.removed=candidates.size
 for(const b of after)cur.delta[b.change]++
 // This comparison is descriptive: a miss in a partial window is not novelty.
 const prior=before.filter(b=>!b.hidden&&!b.limited&&b.type!=='tool_use')
    .flatMap(b=>b.lines.filter((_,i)=>!b.attached?.has(i)))
 const compare=compareUnits(prior.length?prior:null)
 for(const b of after)b.compare=compare
}
function describe({step,time,status,direct,final,start,comparable,gaps,delta,blocks}){
 return {step,time,status,direct,final,start,comparable,gaps,delta,blocks:blocks.map(b=>({
    id:b.id,path:b.path,role:b.role,type:b.type,origin:b.origin,materialType:b.materialType,
    tool:b.tool,paired:b.paired,change:b.change,source:b.source,fromStep:b.fromStep,layer:b.layer,
    lines:b.lines.length,chars:b.chars??null}))}
}
function totals(frames){
 const observed=new Map()
 for(const frame of frames)for(const b of frame.blocks){
   if(b.type!=='tool_result'||b.role!=='user'||b.source==='digest'||!b.lines.length||observed.has(b.hash))continue
   // A later copy can have a readable tool name even when the original call
   // was never verified. Count only pairs present at the first verified result.
   const call=frame.blocks.find(x=>x.id===b.paired)
   observed.set(b.hash,!!call&&call.source!=='digest'&&(frame.direct||call.layer===b.layer))
 }
 return {direct:frames.filter(f=>f.direct).length,recovered:frames.filter(f=>f.blocks.some(b=>b.source==='recovered')).length,
    results:observed.size,pairs:[...observed.values()].filter(Boolean).length,final:frames.filter(f=>f.final).length}
}
export async function readTrajectory(db,cfg,anchor,ms,signal=AbortSignal.timeout(5000)){
 const series=await sequence(db,cfg,anchor,ms)
 if(!series)return
 const {rows,total,gaps,stage}=series
 const snapshotRows=await db.query(`SELECT request_id,scope_hash,snapshot-'points' AS snapshot FROM recovery_blocks
    WHERE request_id=ANY($1) AND created_at>=now()-interval '7 days' AND pg_column_size(snapshot)<1048576
      AND octet_length(snapshot::text)<1048576`,[rows.map(r=>r.request_id)])
 const snapshots=new Map(snapshotRows.rows.map(s=>[s.request_id,s]))
 const later=new Map(),frames=[],evidence=[],budget={archives:maxArchives,lines:48000,chars:2500000,blocks:4096}
 for(const r of rows){
   signal.throwIfAborted()
   const snap=snapshots.get(r.request_id),owner=scope(cfg,r)
   const obs=reliable(r)&&snap?.scope_hash===owner?observation(snap.snapshot):null
   const kind=r.final_state==='verified'?'session_snapshot':'refusal'
   const record=!r.has_file?{state:'missing'}:budget.archives--<=0?{state:'budget'}:await archive(db,cfg,r,kind,true)
   const size=record.entry?.blocks.filter(available).length??obs?.blocks.length??0
   if(size>budget.blocks){
     gaps.push('达到 4096 个块的读取上限，未处理更早记录。');break
   }
   budget.blocks-=size
   if((!obs&&!record.entry)||frames.length&&frames[0].segment!==r.segment)later.clear()
   const f=makeFrame(r,record,obs,later,budget,signal)
   f.state=record.state
   f.segment=r.segment
   if(r.breakBefore)f.gaps.push(r.breakBefore)
   if(!frames.length)f.status='refusal'
   frames.unshift(f)
   evidence.push([owner,r.created_at,r.attempt_count,r.attempt_ok,r.outbound_session_id,account(r),r.model,r.upstream_model,
      r.started_at,r.completed_at,r.final_state,record.entry?.digest||record.state,obs?.layer,obs?.start,obs?.blocks.map(identity)])
   // An invalid archive or a missing observation cannot be a bridge between steps.
   if(!['verified','missing'].includes(record.state)||(!record.entry&&!obs))later.clear()
 }
 if(!frames.length)return
 const aliases=new Map()
 for(const [i,f] of frames.entries()){
    signal.throwIfAborted()
    if(i>0&&frames[i-1].segment!==f.segment)f.delta.unknown=f.blocks.length
    else compareFrames(frames[i-1],f)
    for(const b of f.blocks)for(const line of b.lines){
      if(line.length<=8192&&!aliases.has(line.trim()))aliases.set(line.trim(),aliases.size+1)
    }
 }
 const coverage=totals(frames)
 if(!coverage.final)gaps.push('没有最终发送快照，无法确认提供方实收内容。')
 else gaps.push('最终发送快照只记录发送端内容，不能确认提供方的判断依据。')
 if(coverage.direct<frames.length)gaps.push('核回的片段只证明对应位置的内容，不能还原完整原始提示。')
 if(frames.some(f=>f.blocks.some(b=>b.source==='digest')))gaps.push('部分位置仅有摘要，未补写缺失文字。')
 const steps=frames.map(describe)
 const version=mac(cfg,['trajectory-v1',stage,total,evidence,steps,gaps]).slice(0,32)
 const index={version,stage,total,limited:frames.length<total,coverage,gaps,steps}
 return {index,frames,aliases,eligible:!!reliable(rows[0])&&timed(rows[0])&&stage!=='upstream_refusal_unverified'}
}
export function trajectoryPage(view,{version,step,block,offset}){
 if(view.index.version!==version||!Number.isSafeInteger(step)||!Number.isSafeInteger(offset)||offset<0)return
 const b=view.frames.find(f=>f.step===step)?.blocks.find(b=>b.id===block)
 if(!b||offset>=b.lines.length||b.limited||b.hidden)return
 return {version,step,...projectBlock(b,offset,view.aliases)}
}
