import { modelInput, validateAnalysisPacket, validateAnalysisAnswer } from './analysis-contract.mjs'
import { createServer } from 'node:net'
import { createInterface } from 'node:readline'
import { readFile } from 'node:fs/promises'
import { runCli } from './cli.mjs'
import { validateTrajectoryPacket, validateTrajectoryAnswer } from './trajectory-contract.mjs'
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

  function replySingleMessage(res, answer) {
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
    let timer = setTimeout(() => socket.destroy(), 88000)
    let byteLimit = 1250000
    let bytes = 0
    socket.on('data', (b) => {
      bytes += b.length
      if (bytes > byteLimit) socket.destroy()
    })
    const reader = createInterface({ input: socket })
    const cancellation = new AbortController()
    socket.once('close', () => { reader.close(); cancellation.abort() })
    const lines = reader[Symbol.asyncIterator]()
    try {
      const firstLine = await lines.next()
      if (firstLine.done) throw Error('empty_packet')
      const packet = JSON.parse(firstLine.value)
      const analysis = packet.version === 'VMREC-DIAG-05'
      const trajectory = packet.version === 'VMREC-DIAG-03'
      const step = trajectory || packet.version === 'VMREC-DIAG-02'
      const validate = analysis ? validateAnalysisAnswer : trajectory ? validateTrajectoryAnswer : validateStepAnswer
      if (packet.version && packet.version !== 'VMREC-DIAG-01' && !step && !analysis) throw Error('invalid_step_contract')
      if (analysis) {
        validateAnalysisPacket(packet)
        clearTimeout(timer)
        timer = setTimeout(() => socket.destroy(), Number(options.analysisTimeoutMs || 195000))
        byteLimit = 8000000
      }
      if (step) (trajectory ? validateTrajectoryPacket : validateStepPacket)(packet)
      const activeSkill = analysis ? analysisSkill : trajectory ? trajectorySkill : step ? stepSkill : skill
      const activeSchema = analysis ? analysisSchema : step ? stepSchema : schema
      const parsedActiveSchema = JSON.parse(activeSchema)

      const result = await runCli(
        packet,
        async (payload, res, meta = { turn: 1, maxTurns: 1 }) => {
          const format = payload.text?.format
          if (format?.schema && !isDeepStrictEqual(format.schema, parsedActiveSchema)) throw Error('bad_schema')
          if (meta.turn === 1 && !format?.schema) throw Error('bad_schema')
          if (meta.turn === 1 && !payload.input?.some?.((m) => m.content?.some?.((b) => b.text?.includes(modelInput(packet))))) {
            throw Error('missing_input')
          }
          if (analysis) {
            // Bounded multi-turn relay: controller validates pinned skill/schema, filters tools, and relays SSE.
            const turnReq = {
              type: 'llm_turn',
              turn: meta.turn,
              maxTurns: meta.maxTurns,
              skill: activeSkill,
              schema: activeSchema,
              payload: {
                input: payload.input,
                instructions: payload.instructions,
                tools: payload.tools,
                previous_response_id: payload.previous_response_id,
                reasoning: payload.reasoning,
                text: payload.text,
              },
            }
            socket.write(JSON.stringify(turnReq) + '\n')
            const replyLine = await lines.next()
            if (replyLine.done) throw Error('controller_closed')
            const controllerMsg = JSON.parse(replyLine.value)
            if (controllerMsg && controllerMsg.type === 'sse_raw' && typeof controllerMsg.sse === 'string') {
              res.writeHead(200, { 'Content-Type': 'text/event-stream' })
              res.end(controllerMsg.sse)
              return
            }
            // Fallback single-turn JSON answer from legacy controller/tests
            validate(packet, controllerMsg)
            replySingleMessage(res, controllerMsg)
            return
          }
          // Legacy single-turn path (VMREC-DIAG-01/02/03)
          socket.write(JSON.stringify({ skill: activeSkill, schema: activeSchema }) + '\n')
          const answerLine = await lines.next()
          if (answerLine.done) throw Error('controller_closed')
          const answer = JSON.parse(answerLine.value)
          if (step) validate(packet, answer)
          replySingleMessage(res, answer)
        },
        undefined,
        {
          binary: options.cliBinary,
          signal: cancellation.signal,
          model: options.model,
          reasoningEffort: options.reasoningEffort,
          shellTool: options.shellTool,
          webSearch: options.webSearch,
          maxTurns: options.maxTurns,
          timeoutMs: options.analysisTimeoutMs,
        },
      )
      if (step || analysis) validate(packet, result)
      socket.end(JSON.stringify(analysis ? { type: 'final', result } : result) + '\n')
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
