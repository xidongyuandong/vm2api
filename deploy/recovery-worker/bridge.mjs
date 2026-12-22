import {modelInput,validateAnalysisPacket,validateAnalysisAnswer} from './analysis-contract.mjs'
import { createServer } from 'node:net'
import { createInterface } from 'node:readline'
import { readFile } from 'node:fs/promises'
import { runCli } from './cli.mjs'
import {validateTrajectoryPacket,validateTrajectoryAnswer} from './trajectory-contract.mjs'
import { validateStepPacket, validateStepAnswer } from './step-contract.mjs'
import { isDeepStrictEqual } from 'node:util'
const skill = await readFile(new URL('./vm2api-recovery-diagnosis/SKILL.md', import.meta.url), 'utf8')
const schema = await readFile(new URL('./report.schema.json', import.meta.url), 'utf8')
const trajectorySkill = await readFile(new URL('./vm2api-trajectory-review/SKILL.md', import.meta.url), 'utf8')
const stepSkill = await readFile(new URL('./vm2api-step-review/SKILL.md', import.meta.url), 'utf8')
const stepSchema = await readFile(new URL('./step-report.schema.json', import.meta.url), 'utf8')
const analysisSkill = await readFile(new URL('./vm2api-root-analysis/SKILL.md', import.meta.url), 'utf8')
const analysisSchema = await readFile(new URL('./analysis-report.schema.json', import.meta.url), 'utf8')
export function createWorker(options = {}) {
  let active = false
  // Only a single validated output message is relayed back to Codex. Never pass through tool calls.
  function reply(res, answer) {
    const item = {
      type: 'message',
      id: 'msg_review',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: JSON.stringify(answer), annotations: [] }],
    }
    const events = [
      { type: 'response.created', response: { id: 'resp_review' } },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.completed', response: { id: 'resp_review', status: 'completed', output: [item] } },
    ]
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    for (const event of events) res.write('event: ' + event.type + '\ndata: ' + JSON.stringify(event) + '\n\n')
    res.end()
  }
  return createServer(async (socket) => {
    socket.on('error', () => {})
    if (active) {
      socket.destroy()
      return
    }
    active = true
    const timer = setTimeout(() => socket.destroy(), 88000)
    let bytes = 0
    socket.on('data', (b) => {
      bytes += b.length
      if (bytes > 1250000) socket.destroy()
    })
    const reader = createInterface({ input: socket })
    const cancellation = new AbortController()
    socket.once('close', () => { reader.close(); cancellation.abort() })
    const lines = reader[Symbol.asyncIterator]()
    try {
      const packet = JSON.parse((await lines.next()).value)
      const analysis=packet.version==='VMREC-DIAG-05'
      const trajectory=packet.version==='VMREC-DIAG-03'
      const step=trajectory||packet.version==='VMREC-DIAG-02'
      const validate=analysis?validateAnalysisAnswer:trajectory?validateTrajectoryAnswer:validateStepAnswer
      if(packet.version&&packet.version!=='VMREC-DIAG-01'&&!step&&!analysis)throw Error('invalid_step_contract')
      if(analysis)validateAnalysisPacket(packet)
      if(step)(trajectory?validateTrajectoryPacket:validateStepPacket)(packet)
      const activeSkill=analysis?analysisSkill:trajectory?trajectorySkill:step?stepSkill:skill,activeSchema=analysis?analysisSchema:step?stepSchema:schema
      const result = await runCli(packet, async (payload, res) => {
        const format = payload.text?.format
        if (!isDeepStrictEqual(format?.schema, JSON.parse(activeSchema))) throw Error('bad_schema')
        if (!payload.input.some((m) => m.content?.some?.((b) => b.text?.includes(modelInput(packet)))))
          throw Error('missing_input')
        // The controller accepts only these pinned files, never the agent environment or its other instructions.
        socket.write(JSON.stringify({ skill:activeSkill, schema:activeSchema }) + '\n')
        const answer = JSON.parse((await lines.next()).value)
        if(step||analysis)validate(packet,answer)
        reply(res, answer)
      },undefined,{binary:options.cliBinary,signal:cancellation.signal})
      if(step||analysis)validate(packet,result)
      socket.end(JSON.stringify(result) + '\n')
    } catch (e) {
      const reason = [
        'bad_schema',
        'missing_input',
        'cli_exit',
        'no_skill_request',
        'unexpected_request',
        'skill_not_loaded',
        'oversize',
      ].includes(e.message)
        ? e.message
        : 'review_unavailable'
      console.warn('recovery worker', reason)
      socket.destroy()
    } finally {
      clearTimeout(timer)
      active = false
    }
  })
}
