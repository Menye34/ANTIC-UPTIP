import { useEffect, useRef, useState } from 'react'
import AnalystDashboard from './AnalystDashboard'
import type { AnalystDashboardState } from './AnalystDashboard'
import {
  DashboardRequestError,
  getDashboard,
} from '../services/dashboard'
import { mapDashboard } from '../services/dashboardMapper'

interface Props {
  userId: string
  username: string
  signingOut: boolean
  logoutFailed: boolean
  onSignOut: () => void
  onExpired: () => void
}

export default function AnalystDashboardContainer({
  userId,
  username,
  signingOut,
  logoutFailed,
  onSignOut,
  onExpired,
}: Props) {
  const [state, setState] = useState<AnalystDashboardState>({
    status: 'loading',
  })

  const onExpiredRef = useRef(onExpired)
  onExpiredRef.current = onExpired

  useEffect(() => {
    const controller = new AbortController()

    setState({ status: 'loading' })

    async function loadDashboard() {
      try {
        if (!userId || !username) {
          throw new Error('Missing authenticated analyst identity')
        }

        const response = await getDashboard(controller.signal)

        if (controller.signal.aborted) return

        if (response.analyst.username !== username) {
          throw new Error('Dashboard identity mismatch')
        }

        const data = mapDashboard(response)

        setState({ status: 'ready', data })
      } catch (error) {
        if (controller.signal.aborted) return

        setState({ status: 'unavailable' })

        if (
          error instanceof DashboardRequestError &&
          error.status === 401
        ) {
          onExpiredRef.current()
        }
      }
    }

    void loadDashboard()

    return () => controller.abort()
  }, [userId, username])

  return (
    <AnalystDashboard
      state={state}
      signingOut={signingOut}
      logoutFailed={logoutFailed}
      onSignOut={onSignOut}
    />
  )
}
