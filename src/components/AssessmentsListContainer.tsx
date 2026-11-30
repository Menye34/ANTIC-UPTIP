import { useEffect, useRef, useState } from 'react'
import AssessmentsList, {
  type AssessmentsListState,
} from './AssessmentsList'
import {
  AssessmentRequestError,
  listAssessments,
} from '../services/assessments'

type Props = {
  onExpired: () => void
}

export default function AssessmentsListContainer({
  onExpired,
}: Props) {
  const [state, setState] = useState<AssessmentsListState>({
    kind: 'loading',
  })

  const [attempt, setAttempt] = useState(0)
  const expiredHandler = useRef(onExpired)

  useEffect(() => {
    expiredHandler.current = onExpired
  }, [onExpired])

  useEffect(() => {
    const controller = new AbortController()

    setState({ kind: 'loading' })

    async function loadAssessments() {
      try {
        const assessments = await listAssessments(
          controller.signal,
        )

        if (controller.signal.aborted) return

        setState({
          kind: 'ready',
          assessments,
        })
      } catch (error) {
        if (controller.signal.aborted) return

        if (
          error instanceof AssessmentRequestError &&
          error.status === 401
        ) {
          expiredHandler.current()
          return
        }

        setState({ kind: 'unavailable' })
      }
    }

    void loadAssessments()

    return () => controller.abort()
  }, [attempt])

  return (
    <AssessmentsList
      state={state}
      onRetry={() => setAttempt(value => value + 1)}
    />
  )
}
