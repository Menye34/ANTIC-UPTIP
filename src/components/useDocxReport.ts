import { useEffect, useState } from 'react'
import {
  renderDocxReport,
  type DocxRenderedPage,
} from './docxReportRenderer'

type DocxReportState = {
  artifact: Blob | null
  pages: DocxRenderedPage[]
  loading: boolean
  error: string
}

export function useDocxReport(artifact: Blob | null) {
  const [state, setState] = useState<DocxReportState>({
    artifact: null,
    pages: [],
    loading: false,
    error: '',
  })

  useEffect(() => {
    let cancelled = false

    setState({
      artifact,
      pages: [],
      loading: Boolean(artifact),
      error: '',
    })

    if (!artifact) return

    const source = artifact

    async function render() {
      try {
        const pages = await renderDocxReport(source)

        if (cancelled) return

        setState({
          artifact: source,
          pages,
          loading: false,
          error: '',
        })
      } catch {
        if (cancelled) return

        setState({
          artifact: source,
          pages: [],
          loading: false,
          error: 'Unable to render the DOCX report.',
        })
      }
    }

    void render()

    return () => {
      cancelled = true
    }
  }, [artifact])

  const current = state.artifact === artifact
    ? state
    : {
        artifact,
        pages: [],
        loading: Boolean(artifact),
        error: '',
      }

  return {
    pages: current.pages,
    totalPages: current.pages.length,
    loading: current.loading,
    error: current.error,
  }
}
