import { classify, localStages, refusalStages, linkEffects, mappingStatus } from './recovery-decision.mjs'

// Only reviewed text crosses the panel boundary. A historical match is never
// evidence of the exact deployment or policy in effect at that time.
const localNames={
  session_block:'原会话已受限',device_block:'请求命中了设备限制',
  exact_replay:'网关匹配到已有拒答记录',similar_replay:'网关匹配到相似的历史请求',
  tool_block:'网关拦截了工具调用',local:'网关在本地拦截了请求',
}
const other={
 success:['这次请求已完成','最终结果是成功。','无需修改这一步。'],
 billing:['先核对客户端的计费条件','记录指向客户端计费或使用资格。','请管理员核对当前客户端与订阅的适用范围。'],
 auth:['请先核对账号授权','当前有认证或权限异常，不能据此判定账号已被停用。','请管理员核对当前授权及提供方的正式通知。'],
 rate_limit:['先核对服务限流或配额','这次调用返回了限流信号。','按服务给出的恢复时间检查配额和可用性。'],
 timeout:['这次调用未按时完成','超时本身无法说明请求内容有问题。','核对服务可用性，并确认原操作有没有完成。'],
 protocol:['先检查请求格式','记录指向请求格式或协议错误。','请核对客户端支持的参数，以及工具调用与结果是否成对。'],
 conflict:['记录相互矛盾，暂时无法定位','不同来源的请求状态或尝试记录不一致。','复制脱敏复核单，请管理员核对原始记录。'],
 unknown:['暂时无法判断是哪一步受限','没有找到足够的风控或上游拒答证据。','请核实事件时间与当前任务是否一致。'],
}
const time=value=>new Date(Date.parse(value)+28800000).toISOString().slice(11,19)
const branchFor=stage=>({
 session_block:2,device_block:2,tool_block:3,local:3,exact_replay:4,similar_replay:4,
 billing:5,auth:5,timeout:5,protocol:8,rate_limit:8,gateway_refusal:6,upstream_refusal:6,
 upstream_refusal_unverified:6,
})[stage]
export function explain(row,report,diagnosis,catalog,ms,sourceRef){
 const d=classify(row,[],ms), stage=d.stage
 const facts=[],limitations=[],effects=linkEffects(row)
 const mapping=mappingStatus(ms)
 const branch=branchFor(stage)
 const id=branch?'VM-NATIVE-'+String(branch).padStart(2,'0'):null
 const mapped=id&&catalog?.native?.branches?.some(b=>b.id===id)&&catalog.native.version===mapping?.version&&mapping?.branches?.[id]==='matched'
 const version=mapped?mapping.version:undefined
 if(id&&!mapped)limitations.push('缺少可核实的对应代码版本，仅展示已记录的事实。')
 if(row.attempt_count>0)facts.push('有 '+row.attempt_count+' 次出站尝试。')
 else if(row.attempt_count===0)facts.push('本次没有记录到出站尝试。')
 if(row.intercept_kind==='pass')facts.push('前置检查已放行。')
 if(row.archived)facts.push('已核对同一请求的归档摘要。')
 if(row.risk_bucket==='policy_suspect')facts.push('网关标记为疑似误拒，不能据此判定新违规。')
 if(row.device_source||row.scoped_session_source)limitations.push('缺少当时完整的策略快照，无法由累计值推算本次加了几次。')
 const answer={headline:'',explanation:'',action:'',stop:'',facts,limitations,effects,version}
 if(mapped)answer.branch=id
 if(stage==='conflict'){answer.effects=[];limitations.push('来源不一致，未采用存在冲突的动作。')}
 if(localStages.has(stage)){
   answer.headline=localNames[stage]
   answer.explanation='这次请求在发送前结束，没有产生新的上游拒答。'
   if(stage==='exact_replay'||stage==='similar_replay'){
     answer.explanation+='匹配结果不能解释早先被拒的具体内容。'
     if(row.device_source)answer.explanation+='本次本地请求也被记录为设备限制的来源。'
   }
   if(stage==='tool_block')answer.action='请核对本轮调用的工具是否符合当前项目的工具使用规定。'
   else if(sourceRef){
     answer.sourceRef=sourceRef
     answer.sourceLabel='查看限制来源'
     answer.action='请回看 '+time(row.source.created_at)+' 记录的源请求。无需修改本次输入。'
   }else answer.action='现有证据不能唯一定位之前的源请求，请复制脱敏复核单。'
   answer.stop='不要反复提交同一请求来验证原因。'
   return answer
 }
 if(!refusalStages.has(stage)){
   ;[answer.headline,answer.explanation,answer.action]=other[stage]||other.unknown
   if(stage!=='success')answer.stop='没有内容拒答依据时，无需改写任务。'
   return answer
 }
 const structured=stage==='upstream_refusal'
 const weak=stage==='upstream_refusal_unverified'
 const available=report.status==='compared'&&report.previous?.verified&&report.coverage?.comparable===true
 const tool=available&&report.previous.requestedTool&&diagnosis.checks.some(x=>x.id==='output')
 const when=Number.isFinite(Date.parse(row.created_at))?time(row.created_at)+' ':''
 answer.headline=weak?'这次只有待核实的拒答信号':'请回看 '+when+(tool?'工具返回后的请求':'这次被拒的请求')
 const why=structured?'同一次出站响应有明确的拒答停止信号。':weak?'只有错误标记，无法确认提供方是否明确拒答。':'请求发出后，网关将返回结果判为拒答。'
 const prior=available&&report.previous?.time?time(report.previous.time)+' 上一步成功。':''
 answer.explanation=prior+why
 if(tool){
   const changes=(report.findings||[]).filter(f=>['added','changed'].includes(f.action))
   const results=changes.filter(f=>f.kind==='tool')
   if(results.length===1&&Number.isInteger(results[0].afterChars))
     answer.explanation+='这一步带入了 '+results[0].afterChars+' 个字符的工具结果。'
   if(!changes.some(f=>f.kind==='input'))answer.explanation+='可比较的部分没有新增提问，先不用改写原问题。'
 }
 if(!weak&&!row.device_source&&(row.session_source||row.scoped_session_source))
   limitations.push('会话限制指向本次请求。当前设备台账没有保留这一步的设备锁，不能套用后一次记录。')
 if(!weak&&row.device_source)answer.explanation+=row.session_source||row.scoped_session_source?'设备和原会话都有独立的限制记录。':'设备限制记录指向这一步。'
 if(row.local_hits>0)facts.push('后续本地拦截没有再次发往上游。')
 if(!structured)limitations.push('缺少与本次响应绑定的提供方拒答类别。')
 limitations.push('无法证明哪一段内容触发了拒答。')
 if(tool)answer.action='打开本地工具记录，核对返回内容是否与本轮任务有关。'
 else if(!available||weak)answer.action='请核对原请求与对应的响应。缺少可比材料时，可复制脱敏复核单。'
 else answer.action=diagnosis.checks[0]?.label||'核对本轮新增内容的来源。'
 answer.stop=tool?'若材料必要且有权使用，就无需改写。原记录缺失时请交由管理员复核。':'若没有可核实的问题，无需猜测或反复改写提问。'
 if(available&&sourceRef){answer.sourceRef=sourceRef;answer.sourceLabel='查看上一步成功记录'}
 if(diagnosis.caution)facts.push(diagnosis.caution)
 return answer
}
