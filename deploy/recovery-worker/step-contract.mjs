const types=['directory_listing','assessment_values','field_names','aggregate_statistics','restriction_notice','unknown']
const origins=['tool_result','user_message','assistant_tool_call','system_instruction','quoted_context','other_context','user_input']
const comparisons=['exact_line','full_name','parent_only','not_found','unavailable']
const kinds=['scope','content','source','unknown']
function check(value){if(!value)throw Error('invalid_step_contract')}
function exact(value,names){check(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===names)}
export function validateStepPacket(packet){
 exact(packet,'comparable,items,source,version')
 check(packet.version==='VMREC-DIAG-02'&&typeof packet.comparable==='boolean'&&['worker','outbound','inbound','unknown'].includes(packet.source)&&Array.isArray(packet.items)&&packet.items.length<=12)
 for(const item of packet.items){
  exact(item,'comparison,control,kind,layer,materialType,origin,priorReference,ruleIds,valuesPresent')
    check(['identical_block','tag_only','none_found','unavailable'].includes(item.control)&&typeof item.priorReference==='boolean'&&['executor','final_sent','inbound'].includes(item.layer))
  check(kinds.includes(item.kind)&&types.includes(item.materialType)&&origins.includes(item.origin)&&comparisons.includes(item.comparison)&&(item.valuesPresent===null||typeof item.valuesPresent==='boolean')&&Array.isArray(item.ruleIds)&&item.ruleIds.length<=6&&new Set(item.ruleIds).size===item.ruleIds.length&&item.ruleIds.every(id=>/^VM-CONTENT-0[1-6]$/.test(id)))
 }
 return packet
}
export function validateStepAnswer(packet,result){
 validateStepPacket(packet);exact(result,'findings,missing')
 check(Array.isArray(result.findings)&&result.findings.length<=3&&['none','provider','material','goal','comparison'].includes(result.missing)&&(result.findings.length>0||result.missing!=='none'))
 const seen=new Set()
 for(const finding of result.findings){exact(finding,'index,reason');check(Number.isInteger(finding.index)&&finding.index>=0&&finding.index<packet.items.length&&packet.items[finding.index].kind===finding.reason&&!seen.has(finding.index));seen.add(finding.index)}
 return result
}
