import {reviewEdits} from './recovery-content.mjs'
import {randomUUID} from 'node:crypto'
import {
  modelInput,
  resolveCase,
  getCaseVersion,
  analysisVersion,
  validateAnalysisPacket,
  validateAnalysisAnswer,
} from './recovery-analysis-contract.mjs'
import {executeAnalysis} from './recovery-deep.mjs'

const bytes=value=>Buffer.byteLength(JSON.stringify(value))
const missingPrior='由于未找到上一步请求记录，无法对比本次请求的变化。请联系管理员核查。'
export function priorNotice(index){
  const previous=index.previous??index.steps?.at(-2)
  if(previous){
    if(Array.isArray(previous.blocks)&&!previous.blocks.some(b=>!b.hidden&&b.role!=='system'&&b.lines>0))
      return '由于上一步没有可核对的正文，无法完整比较请求变化。请联系管理员核查。'
    return ''
  }
  const n=index.current?.step??index.steps?.at(-1)?.step
  if(n===1)return missingPrior
  if(!n)return ''
  return '由于无法核实第 '+n+' 步的上一条请求，无法判断本次请求有哪些变化。请联系管理员核查。'
}

// This projection is for an isolated model only. Never persist it or return it to the panel.
function redact(text){
  return text.replace(/(?:\bBearer\s+\S+|\b(?:sk-|kin-panel-|ghp_)[\w.-]+|\beyJ[\w-]+\.[\w-]+\.[\w-]+|(?:password|密钥|口令|密码|令牌|secret|api[_-]?key|authorization|cookie|token|private[_ -]?key)["']?\s*[:=].*)/gi,'〈凭据已遮盖〉')
    .replace(/(?:["']?(?:password|secret|api[_-]?key|authorization|cookie|access[_-]?token|token)["']?\s*[:=]|\b(?:gh[oapsu]_|github_pat_|AKIA)\w{8,}).*/gi,'〈凭据已遮盖〉')
    .replace(/(?:https?:\/\/\S+|[\w.+-]+@[\w.-]+\.[a-z]+|\b\d{11}\b|\b[a-f0-9]{32,}\b|\/(?:Users|home)\/[^/\s]+)/gi,'〈标识已遮盖〉')
}

function sides(view){
  if(view.frames)return view.frames.map(f=>({...f,side:'trajectory'}))
  const result=[],seen=new Set()
  for(const side of ['success','previous','current']){
    const entry=view[side]
    if(!entry||seen.has(entry))continue
    seen.add(entry)
    result.push({...entry,step:entry.row.step??0,side:entry===view.previous?'previous':side,status:entry.row.final_state})
  }
  return result.sort((a,b)=>a.step-b.step)
}

export function buildEvidence(view,runId=randomUUID()){
  const {index}=view,locations=new Map(),chunks=[[]],gaps=[],notes=new Set()
  let used=0,complete=!index.limited
  function note(s){
    if(!s||notes.has(s))return
    notes.add(s)
    if(bytes(gaps)+bytes(s)<2400)gaps.push(s)
    else if(complete||!gaps.includes('部分缺口说明超限。')){complete=false;gaps.push('部分缺口说明超限。')}
  }
  if(index.provider)note([index.provider.label,index.provider.explanation].filter(Boolean).join(''))
  for(const g of index.gaps||[])note(g)
  function add(rec,loc){
    const id='r'+locations.size,record={id,...rec},size=bytes(record)+1
    if(used+size>11500){chunks.push([]);used=0}
    chunks.at(-1).push(record);used+=size;locations.set(id,loc)
  }
  for(const frame of sides(view)){
    const {step,side}=frame
    if(frame.state&&frame.state!=='verified'||frame.direct===false)complete=false
    for(const gap of frame.gaps||[])note('第 '+step+' 步：'+gap)
    const signals=[frame.status,...(frame.response||[])].filter(Boolean)
    if(signals.length)note('第 '+step+' 步记录：'+signals.join('，'))
    let privateBlock=false
    for(const b of frame.blocks){
      if(b.role==='system'||!['user','assistant'].includes(b.role)||!['text','tool_result','tool_use'].includes(b.type))continue
      if(b.limited||b.source==='digest'){
        complete=false;note('第 '+step+' 步 '+b.id+' 的正文受限或只有摘要。');continue
      }
      if(b.hidden)continue
      let embedded=false
      for(const [i,visible] of b.lines.entries()){
        const edit=b[reviewEdits]?.[i]
        const raw=edit?.text??visible
        if(edit&&/<(?:system-reminder|local-command[^>]*|system|thinking)>/i.test(raw))embedded=true
        const instruction=embedded
        if(edit&&/<\/(?:system-reminder|local-command[^>]*|system|thinking)>/i.test(raw))embedded=false
        // Private keys and automatically attached instructions can span lines.
        if(/-----BEGIN [\w ]*PRIVATE KEY-----/.test(raw))privateBlock=true
        const secret=privateBlock
        if(/-----END [\w ]*PRIVATE KEY-----/.test(raw))privateBlock=false
        if(b.instructions?.has(i))continue
        const attached=b.attached?.has(i)
        const text=instruction?'〈自动指令已遮盖〉':secret?'〈私密资料已遮盖〉':attached&&/^\s*<(?:system-reminder|local-command)/i.test(raw)?'〈自动指令已遮盖〉':redact(raw)
        const loc={step,side,layer:b.layer||"unknown",block:b.id,line:i+1,end:i+1,path:b.path}
        const origin=attached?'quoted_context':(b.origin||b.type)+(b.tool?' · '+b.tool:'')+(edit?' · '+edit.label:'')
        const success=frame.status==='verified'||frame.status==='success'&&frame.direct===true
        const common={step,success,block:b.id,line:i+1,origin,layer:b.layer||'unknown',change:b.change||'unknown'}
        // Split on Unicode code points. All fragments retain their original line number.
        if(bytes(text)<11000)add({...common,text},loc)
        else{
          let piece='',length=0
          for(const ch of text){
            const n=bytes(ch)-2
            if(length+n>10000){add({...common,text:piece},loc);piece='';length=0}
            piece+=ch;length+=n
          }
          add({...common,text:piece},loc)
        }
      }
    }
  }
  if(!locations.size){complete=false;note('本次只有事件元数据，没有可审正文。')}
  const packets=chunks.map((records,i)=>validateAnalysisPacket({version:analysisVersion,runId,part:i+1,parts:chunks.length,
    stage:index.stage,gaps,records}))
  return {packets,locations,complete}
}

// Coalesce only by byte budget. No topic selection or elision of repeated evidence.
export function coalesce(packets){
 const first=packets[0],groups=[]
 function group(list){
  const p={...first,compact:true,records:list.flatMap(x=>x.records)}
  if(bytes(p)<=1198000 && Buffer.byteLength(modelInput(p))<=318000){groups.push(p);return}
  if(list.length===1)throw Error('oversize')
  const mid=Math.ceil(list.length/2)
  group(list.slice(0,mid));group(list.slice(mid))
 }
 group(packets)
 return groups.map((p,i)=>validateAnalysisPacket({...p,gaps:[...p.gaps],part:i+1,parts:groups.length}))
}
export async function analyze(view,cfg,run=executeAnalysis,local=cfg.analysisLocal){
  const runId=randomUUID(),{index}=view
  const coverage={records:0,parts:0,complete:false}
  const base={runId,caseVersion:getCaseVersion(),provider:index.provider,inboundOnly:index.inboundOnly===true,version:index.version,stage:index.stage,notice:priorNotice(index),coverage,workflow:analysisVersion}
  const fail=status=>({...base,mode:'unavailable',status,notice:[base.notice,status].filter(Boolean).join(' '),reports:[]})
  if(!local?.isolatedLocal&&!local?.external)return fail('未配置获准的本地 Agent，分析未运行。请联系管理员。')
  const signal=AbortSignal.timeout(200000)
  try{
    const {packets:raw,locations,complete}=buildEvidence(view,runId)
    const packets=local.external?coalesce(raw):raw
    const reports=[]
    coverage.totalParts=packets.length
    for(const packet of packets){
      signal.throwIfAborted()
      // Carry the Agent's running task interpretation, never a code-picked list.
      // A prior interpretation is context only. Every new claim needs local evidence.
      if(reports.length){
        const previous=Array.from(reports.at(-1).purpose).slice(0,190).join('')
        packet.gaps.push('前段 Agent 的暂定任务理解（仅供衔接，不能作为事实引用）：'+previous)
        validateAnalysisPacket(packet)
      }
      const result=validateAnalysisAnswer(packet,await run(local,packet,signal,undefined,local.socketPath))
      signal.throwIfAborted()
      if(!packet.records.length&&result.findings.length)throw Error('unbound')
      for(const field of [result.purpose,...result.missing,...result.findings.flatMap(f=>[f.claim,f.counter,f.action,...f.comparisons.flatMap(m=>[m.similarity,m.difference])])]){
        const verbatim=packet.records.some(r=>!/〈(?:参数|已|其他参数)[^〉]*遮盖〉/.test(r.text)&&((r.text.length>=24)||(r.origin.startsWith('assistant_tool_call')&&r.text.length>=12))&&field.includes(r.text))
        if(redact(field)!==field||verbatim)throw Error('sensitive_output')
      }
      reports.push({...result,findings:result.findings.map(f=>({
        ...f,refs:f.refs.map(id=>locations.get(id)),counterRefs:f.counterRefs.map(id=>locations.get(id)),
        comparisons:f.comparisons.map(m=>{
          const catalogEntry=resolveCase(m.id)
          if(catalogEntry)return {...m,...catalogEntry}
          return {...m,date:'实时检索',source:'公域实时检索（web_search）',observation:m.similarity,limit:m.difference,url:m.url||''}
        })
      }))})
      coverage.records+=packet.records.length;coverage.parts++
    }
    coverage.complete=complete
    const status=complete?'已审阅可用材料。':'部分原始材料不可读，结论只覆盖已核实的记录。'
    return {...base,mode:'agent',reports,status}
  }catch{
    const unread=coverage.totalParts>coverage.parts?'第 '+(coverage.parts+1)+' 至 '+coverage.totalParts+' 段未完成。':''
    return fail('Agent 分析未完成，已核对 '+coverage.parts+' 段。'+unread+'请联系管理员核查执行环境或报告引用。')
  }
}
