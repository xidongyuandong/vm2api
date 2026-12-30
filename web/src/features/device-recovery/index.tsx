import { ExternalLink } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { PageHeader } from '@/components/page-header'

const PAGES = [
  {
    title: '设备恢复中心',
    description: '查看设备锁定状态、请求记录和拒答分析。',
    href: '/api/panel/device-recovery/view',
  },
  {
    title: '拒答知识图谱',
    description: '按原因分类浏览公开案例和处理建议。',
    href: '/api/panel/device-recovery/kb-graph',
  },
] as const

/** 这两页由独立的恢复服务提供，禁止嵌入其他页面，所以在新标签页打开。 */
export function DeviceRecoveryPage() {
  return (
    <PageHeader
      title='设备恢复'
      description='设备被锁定或请求被拒答时，在这里核对原因'
    >
      <div className='grid max-w-3xl gap-4 sm:grid-cols-2'>
        {PAGES.map((page) => (
          <Card key={page.href}>
            <CardHeader>
              <CardTitle>{page.title}</CardTitle>
              <CardDescription>{page.description}</CardDescription>
            </CardHeader>
            <CardContent>
              <Button asChild variant='outline'>
                <a href={page.href} target='_blank' rel='noopener noreferrer'>
                  打开{page.title}
                  <ExternalLink aria-hidden />
                </a>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </PageHeader>
  )
}
