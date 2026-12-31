import { api } from '@/lib/api'

/** 新标签页只能用 Cookie 登录，而 Cookie 会比控制台会话先过期，所以打开前先续期。 */
export const renewPageAccess = () =>
  api('/api/panel/device-recovery', {
    method: 'POST',
    body: JSON.stringify({ action: 'open' }),
  })
