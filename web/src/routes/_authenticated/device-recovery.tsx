import { createFileRoute } from '@tanstack/react-router'
import { DeviceRecoveryPage } from '@/features/device-recovery'

export const Route = createFileRoute('/_authenticated/device-recovery')({
  component: DeviceRecoveryPage,
})
