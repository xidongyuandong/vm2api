import { unlink, lstat } from 'node:fs/promises'
import { createWorker } from './bridge.mjs'
import { networkInterfaces } from 'node:os'

if (
  process.getuid() === 0 ||
  Object.values(networkInterfaces())
    .flat()
    .some((i) => !i.internal)
)
  throw Error('isolation required')
const location = '/run/recovery-bus/worker.sock'
process.umask(0o077)
const server = createWorker()
const existing = await lstat(location).catch((e) => {
  if (e.code !== 'ENOENT') throw e
})
if (existing?.isSocket()) await unlink(location)
server.listen(location, () => console.info('diagnosis ready'))
