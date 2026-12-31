import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/lib/api'
import { DeviceRecoveryPage } from '.'
import { renewPageAccess } from './access'

vi.mock('@/lib/api', () => ({ api: vi.fn(async () => ({ ok: true })) }))

const render = (ready: boolean) => {
  const client = new QueryClient()
  if (ready) client.setQueryData(['device-recovery', 'open'], { ok: true })
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <DeviceRecoveryPage />
    </QueryClientProvider>
  )
}

describe('device recovery page', () => {
  beforeEach(() => vi.clearAllMocks())

  it('renews page access with the console session', async () => {
    await renewPageAccess()
    expect(api).toHaveBeenCalledWith('/api/panel/device-recovery', {
      method: 'POST',
      body: '{"action":"open"}',
    })
  })

  it('offers the links only after access was renewed', () => {
    expect(render(false)).not.toContain('href=')
    const html = render(true)
    expect(html).toContain('/api/panel/device-recovery/view')
    expect(html).toContain('/api/panel/device-recovery/kb-graph')
  })
})
