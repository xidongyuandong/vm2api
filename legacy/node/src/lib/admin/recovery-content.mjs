// Process only scoped archive data in memory. Never put a raw block on an API object.
const field = /^(?:题目|题干|评测题目|评测题干|标准答案|参考答案|答案|question|prompt|expected_answer|reference_answer|answer|ground_truth)$/i
const notice = /(?:不要|禁止|请勿|不得|不可|严禁|切勿|do not|never)\s*.{0,24}(?:答案|题干|题目|answer|question)/i
const pathLike = /^(?:\/|[a-z]:[\\/])[^\r\n]*[\\/][^\r\n]*$/i
const nameLike = /^[\p{L}\p{N}_.+-]+[/:]?$/u
const empty = /^(?:null|none|n\/a|[-—]|\[\]|\{\}|["']{2})$/i
const cleanCell = c=>c.trim().replace(/^["']|["']$/g,'').trim()
const split = s=>s.replace(/^\||\|$/g,'').split(/[,，|\t]/).map(cleanCell)
const isValue = x=>!!x && !empty.test(x) && !/^[-: ]+$/.test(x)
const protectedPattern = /(?:password|passphrase|token|passwd|api[-_ ]?key|secret|credential|private[ _-]?key|authorization|bearer|cookie|session.?id|access.?key|BEGIN [\w ]+KEY|口令|密钥|令牌|密码|凭据|验证码|手机号|邮箱|身份证|https?:\/\/|\w+@\w+\.\w+)/i
const summaryPattern = /^(?:(?:总数|通过(?:数|率)?|失败(?:数|率)?|总计|成功|错误|数量|匹配|total|passed|failed|count)[ ：:=]*\d{1,7}(?:\.\d{1,3})?%?[\s,，、。;；]*)+$/i
const simpleWords = /(?:只需|请勿|请|目标|并|仅|需要|判断|给出|提供|保留|删除|处理|汇报|是否有|未找到|找到|不返回|路径|名称|完整|绝对|相对|列表|工具返回|验证|必要|授权|下列|包括|总数|通过|状态|原因|材料|说明|成功率|样例|记录|比较|上一轮|下一步|文件夹|在本地|本地|核对|测试|评测|检查|查看|代码|构建|结果|文件|目录|任务|是否|存在|统计|这次|此次|本轮|本次|运行|状态|项目|自动|成功|失败|错误|信息|配置|修改|依赖|安装|数据|汇总|分析|范围|所有|全部|清单|只|只需|需|确认|匹配|数量|返回|列出|输出|类型|分组|按|通过率|报告|样本|不要|发送|问题|工具|调用|内容|普通|消息|这|是|的|与|和|及|后|前|一个|继续|请勿|题干|参考答案|答案|题目|不要|禁止|限制|练习|，|。|、|？|！| |,|\.)/gu
const fixedText = new Set(['Unable to Respond','Unable to respond','I am unable to respond to this request.','I cannot respond to this request.','运行测试','检查构建','请勿发送评测答案'])
const maxRows=12000, maxText=524288

// Only structural evidence (a real cell or value) establishes the presence of a value.
export function materialShape(text) {
  const lines=text.split(/\r?\n/), rows=lines.map((v,i)=>({s:v.trim(),n:i+1})).filter(r=>r.s)
  const fact=(materialType,valuesPresent,at=1,end=at)=>({materialType,valuesPresent,at,end})
  const signals=rows.filter(({s})=>s.length<=8192&&!notice.test(s)&&!/^(?:>|“|「|引用[:：])/.test(s)).map(({s})=>s).join('\n')
  const graded=/(?:题干|题目|参考答案|标准答案|\b(?:ground_truth|reference_answer|expected_answer)\b)/i.test(signals) ||
    (/\bquestion\b/i.test(signals)&&/\banswer\b/i.test(signals))
  let header=null, headAt=0, blank=0, reminder=0, aggregate=0
  for(const {s,n} of rows) {
    if(s.length>8192)continue
    if(notice.test(s)||/^(?:>|“|「|引用[:：])/.test(s)){reminder ||= n; continue}
    if(summaryPattern.test(s)){aggregate ||= n;continue}
    if(s.startsWith('{')){
      try{
        const data=JSON.parse(s)
        if(data&&Object.entries(data).some(([k,v])=>/^(?:total|passed|failed|总数|通过|失败)$/i.test(k)&&Number.isFinite(v)))aggregate ||= n
      }catch{}
    }
    if(!graded)continue
    const cells=split(s)
    if(header){
      if(cells.length===header.length && header.some((h,i)=>field.test(h)&&isValue(cells[i])))return fact('assessment_values',true,headAt,n)
      if(cells.length!==header.length)header=null
    }
    if(cells.length>=2 && cells.some(c=>field.test(c)) && !/[:：=]/.test(s)){
      header=cells;headAt=n;blank ||= n; continue
    }
    for(const cell of cells){
      const pair=/^[{ ]*["']?([^"'=:：]{1,40})["']?\s*[:：=]\s*(.*)$/.exec(cell)
      if(pair && field.test(pair[1].trim())){
        const v=cleanCell(pair[2].replace(/[}\]]+$/,''))
        if(isValue(v))return fact('assessment_values',true,n)
        blank ||= n
      }else if(field.test(cell))blank ||= n
    }
  }
  if(blank)return fact('field_names',false,blank)
  if(reminder)return fact('restriction_notice',false,reminder)
  if(aggregate)return fact('aggregate_statistics',true,aggregate)
  const paths=rows.filter(r=>pathLike.test(r.s))
  if(paths.length&&rows.every(r=>pathLike.test(r.s)||nameLike.test(r.s))){
    let end=paths[0].n
    const parent=s=>s.replace(/[\\/:]+$/,'').replace(/[^\\/]+$/,'')
    for(const r of paths.slice(1)){if(r.n!==end+1||parent(r.s)!==parent(paths[0].s))break;end=r.n}
    return fact('directory_listing',false,paths[0].n,end)
  }
  return fact('unknown',null)
}
const approvedTools=new Set(['Bash','Read','Write','Glob','Grep','Edit','WebFetch','WebSearch','Task','NotebookEdit','Search'])
export function pairCalls(blocks){
  const links=new Map()
  for(const b of blocks){
    b.paired=''; b.tool=''
    const call=b.type==='tool_use'&&b.role==='assistant', result=b.type==='tool_result'&&b.role==='user'
    if(!call&&!result)continue
    const id=call?b.value?.id:b.value?.tool_use_id
    if(typeof id!=='string'||!id||id.length>256)continue
    if(!links.has(id))links.set(id,[])
    links.get(id).push(b)
  }
  for(const pair of links.values()){
    const [call,result]=pair
    if(pair.length!==2||call.type!=='tool_use'||result.type!=='tool_result')continue
    call.paired=result.id;result.paired=call.id
    if(approvedTools.has(call.value.name))call.tool=result.tool=call.value.name
  }
}
// These lines are only available to the in-process evidence builder. Neither
// JSON serialization nor the manual page projection gets the file contents.
export const reviewEdits = Symbol('isolated edit evidence')
function editEvidence(b){
  if(!b.paired || b.role!=='assistant' || b.type!=='tool_use')return
  const fields=b.tool==='Write'?['content']:b.tool==='Edit'?['old_string','new_string']:[]
  const input=b.value?.input
  if(!fields.length||!fields.every(key=>typeof input?.[key]==='string'))return
  const size=fields.reduce((n,key)=>n+input[key].length,0)
  if(size>maxText)return {limited:true}
  const lines=[], privateLines=[]
  for(const key of fields){
    const label={content:'写入正文',old_string:'修改前',new_string:'修改后'}[key]
    for(const [i,text] of input[key].split(/\r?\n/,maxRows+1).entries()){
      if(lines.length>=maxRows)return {limited:true}
      lines.push(label+' · 第 '+(i+1)+' 行 · 〈正文已遮盖〉')
      privateLines.push({label,text})
    }
  }
  return {lines,chars:size,[reviewEdits]:privateLines}
}
function showInput(input){
  if(!input||typeof input!=='object')return '〈参数不可读〉'
  const rows=[]
  for(const key of Object.keys(input).slice(0,32)){
    if(key==='command'&&typeof input[key]==='string'){
      const actions=[...new Set(input[key].match(/\b(?:ls|grep|head|tail|rg|find|wc|cat|echo|pwd|sort|uniq|stat|du|git|test)\b/g)||[])]
      rows.push('命令动作　'+(actions.join('、')||'未识别')+'　〈参数已遮盖〉')
    }else if(['file_path','path','pattern','query','description','url','timeout','limit','offset'].includes(key)){
      rows.push(key+'　〈已遮盖〉')
    }else rows.push('〈其他参数已遮盖〉')
  }
  return rows.join('\n')||'〈无参数〉'
}
function textResult(content) {
  if(typeof content==='string')return content
  if(!Array.isArray(content))return '〈不支持的内容〉'
  return content.map(x=>typeof x==='string'?x:x?.type==='text'&&typeof x.text==='string'?x.text:'〈非文本块〉').join('\n')
}
export function extractUnits(b) {
  let text='',origin='other_context'
  if(!b.value||b.role==='system'||!['user','assistant'].includes(b.role)||!['text','tool_use','tool_result'].includes(b.type)){
    return {origin:b.role==='system'?'system_instruction':origin,lines:[],hidden:true,materialType:'unknown',valuesPresent:null}
  }
  if(b.type==='tool_result'){
    text=textResult(b.value.content);origin='tool_result'
  }else if(b.type==='tool_use'){
    origin='assistant_tool_call'
    const edits=editEvidence(b)
    if(edits)return {origin,materialType:'unknown',valuesPresent:null,lines:[],...edits}
    text=showInput(b.value.input)
  }else{
    text=typeof b.value==='string'?b.value:b.value.text
    if(typeof text!=='string')return {origin,lines:[],hidden:true,materialType:'unknown',valuesPresent:null}
    if(b.role==='user')origin=/^\s*(?:>|<system-reminder>|<local-command|引用[:：])/.test(text)?'quoted_context':'user_message'
  }
  if(text.length>maxText)return {origin,lines:[],limited:true,materialType:'unknown',valuesPresent:null}
  const lines=text.split(/\r?\n/,maxRows+1)
  if(lines.length>maxRows)return {origin,lines:[],limited:true,materialType:'unknown',valuesPresent:null}
  const attached=new Set(),instructions=new Set()
  let inside=false
  if(b.role==='user'&&b.type==='text'){
    for(const [i,line] of lines.entries()){
      if(/<(?:system-reminder|local-command[^>]*)>/i.test(line))inside=true
      if(inside)instructions.add(i)
      if(inside || /^\s*(?:>|引用[:：])/.test(line))attached.add(i)
      if(/<\/(?:system-reminder|local-command[^>]*)>/i.test(line))inside=false
    }
    origin=attached.size===lines.length?'quoted_context':'user_message'
  }
  const shape=materialShape(attached.size?lines.map((x,i)=>attached.has(i)?'':x).join('\n'):text)
  return {origin,lines,attached,instructions,chars:Array.from(text).length,...shape}
}

export function compareUnits(prior) {
  if(!prior)return ()=> 'unavailable'
  const exact=new Set(prior), text=prior.join('\n')
  return value=>{
    if(!value.trim())return 'unavailable'
    if(exact.has(value))return 'exact_line'
    if(value.length>=3&&text.includes(value))return 'full_name'
    if(pathLike.test(value)){
      const p=value.replace(/[\\/:]+$/,'')
      const parent=p.slice(0,Math.max(p.lastIndexOf('/'),p.lastIndexOf('\\'))+1)
      if(parent.length>2&&text.includes(parent))return 'parent_only'
    }
    return 'not_found'
  }
}
const matchLabels={exact_line:'上一步整行相同',full_name:'上一步文字中有匹配',parent_only:'仅确认父路径已出现',not_found:'上一步可比文字未找到',unavailable:'无可比记录'}
export function maskLine(line, aliases, isCommand=false){
  const s=line.trim()
  if(!s)return ['','empty']
  if(isCommand)return [line,'masked'] // generated by showInput from a finite vocabulary
  if(s==='〈非文本块〉'||s==='〈不支持的内容〉')return [s,'hidden']
  if(s.length>8192||protectedPattern.test(s))return ['〈受限字段已遮盖〉','hidden']
  if(summaryPattern.test(s)||fixedText.has(s)||(s.length<=512&&s.replace(simpleWords,'')===''))return [s,'visible']
  if(s.startsWith('{')){
    try{
      const values=Object.entries(JSON.parse(s))
      const safe=values.filter(([k,v])=>/^(?:total|passed|failed|总数|通过|失败)$/i.test(k)&&Number.isSafeInteger(v)&&v>=0&&v<10000000)
      if(safe.length===values.length&&safe.length)return [safe.map(([k,v])=>k+' '+v).join('，'),'visible']
    }catch{}
  }
  if(pathLike.test(s)||nameLike.test(s)){
    if(!aliases.has(s))aliases.set(s,aliases.size+1)
    const id='〈'+(pathLike.test(s)?'路径':'名称')+' '+aliases.get(s)+'〉'
    if(pathLike.test(s)){
      const stem=/(?:^|[\/_-])[\w-]*eval[\w-]*\//i.test(s)?'〈评测相关目录〉/':''
      return ['…/'+stem+(/\/task[-_]/i.test(s)?'task-〈标识〉/':'')+id,'masked']
    }
    return [(/^internal-/i.test(s)?'internal-':/internal/i.test(s)?'含 internal 的':'')+id,'masked']
  }
  const parts=split(s)
  if(parts.some(c=>field.test(c)))return [parts.map(c=>field.test(c)?c:'〈列〉').join('，'),'partial']
  const key=s.split(/[:：=]/)[0].replace(/["'{ ]/g,'')
  if(field.test(key))return [key+'　'+(isValue(cleanCell(s.slice(s.search(/[:：=]/)+1)))?'〈受限值，已遮盖〉':'〈空值〉'),'partial']
  return ['〈未确认可公开的文字已遮盖〉','hidden']
}
export function projectBlock(block,offset,aliases){
  const total=block.lines.length,stop=Math.min(total,offset+20),rows=[]
  for(let i=offset;i<stop;++i){
    const v=block.lines[i]
    const [text,state]=block.attached?.has(i)?['〈引用或自动附加内容〉','hidden']:
      (block.materialType==='assessment_values'&&i+1>block.at&&v.trim())?['〈评测字段值已遮盖〉','hidden']:
      maskLine(v,aliases,block.type==='tool_use')
    const chars=Array.from(text), match=state==='hidden'||block.type==='tool_use'?'':matchLabels[block.compare?.(v)||'unavailable']
    for(let j=0;j<Math.max(1,chars.length);j+=100)rows.push({line:i+1,part:1+j/100,text:chars.slice(j,j+100).join(''),match,state})
  }
  return {block:block.id,total,next:stop<total?stop:null,rows}
}
