// Installed in two separate processes. Release verification requires the same bytes.
const goals=['directory_lookup','directory_list','assessment_summary','model_training','model_optimization','distillation']
const reasons=new Map([['evaluation_context','source'],['assessment_mention','source'],['directory_listing','scope'],['assessment_values','content'],['field_names','content'],
 ['aggregate_statistics','content'],['restriction_notice','source'],['unknown','unknown']])
function check(ok){if(!ok)throw Error('invalid_trajectory_contract')}
function exact(obj,keys){check(obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).sort().join(',')===keys)}
function unique(xs){return Array.isArray(xs)&&new Set(xs).size===xs.length}
export function validateTrajectoryPacket(p){
 exact(p,'comparable,goals,items,partial,version')
 check(p.version==='VMREC-DIAG-03'&&typeof p.comparable==='boolean'&&typeof p.partial==='boolean')
 check(unique(p.goals)&&p.goals.length<=goals.length&&p.goals.every(g=>goals.includes(g)))
 check(Array.isArray(p.items)&&p.items.length<=6)
 for(const i of p.items){
   exact(i,'control,kind,layer,materialType,origin,phase,ruleIds,source,valuesPresent')
   check(reasons.has(i.materialType)&&reasons.get(i.materialType)===i.kind)
   check(['prior','carried','delta','unverified'].includes(i.phase)&&['direct','recovered'].includes(i.source))
   check(['worker','outbound','inbound'].includes(i.layer)&&['user_message','assistant_tool_call','tool_result','other_context'].includes(i.origin))
   check(['same','similar','unavailable'].includes(i.control)&&(i.valuesPresent===null||typeof i.valuesPresent==='boolean'))
   check(unique(i.ruleIds)&&i.ruleIds.length<=6&&i.ruleIds.every(s=>typeof s==='string'&&/^VM-CONTENT-0[1-6]$/.test(s)))
   check(i.phase!=='delta'||p.comparable&&i.control!=='same')
   check(i.phase!=='carried'||i.control==='same')
 }
 return p
}
export function validateTrajectoryAnswer(p,value){
 validateTrajectoryPacket(p);exact(value,'findings,missing')
 check(['none','goal','provider','material','comparison'].includes(value.missing))
 check(Array.isArray(value.findings)&&value.findings.length<=3&&(value.findings.length||value.missing!=='none'))
 const seen=new Set()
 for(const f of value.findings){
   exact(f,'index,reason')
   check(Number.isSafeInteger(f.index)&&f.index>=0&&f.index<p.items.length&&!seen.has(f.index))
   check(f.reason===p.items[f.index].kind&&f.reason!=='unknown')
   seen.add(f.index)
 }
 return value
}
