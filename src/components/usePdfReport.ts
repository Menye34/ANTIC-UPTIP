import { useEffect, useState } from 'react'
import type {
  PDFDocumentProxy,
  PDFDocumentLoadingTask,
} from 'pdfjs-dist'

type PdfReportState = {
  document: PDFDocumentProxy | null
  totalPages: number
  loading: boolean
  error: string
}

export default function usePdfReport(
  artifact: Blob | null,
): PdfReportState {
  const [state, setState] = useState<PdfReportState>({
    document: null,
    totalPages: 0,
    loading: false,
    error: '',
  })

  useEffect(() => {
    let cancelled = false
    let loadingTask: PDFDocumentLoadingTask | undefined

    setState({
      document: null,
      totalPages: 0,
      loading: Boolean(artifact),
      error: '',
    })

    if (!artifact) return

    const source = artifact

    async function loadDocument() {
      try {
        const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs')
        const worker = await import(
          'pdfjs-dist/legacy/build/pdf.worker.min.mjs?url'
        )

        if (cancelled) return

        pdfjs.GlobalWorkerOptions.workerSrc = worker.default

        const data = new Uint8Array(
          await source.arrayBuffer(),
        )

        if (cancelled) return

        loadingTask = pdfjs.getDocument({
          data,
          useWorkerFetch: false,
          useWasm: false,
          stopAtErrors: true,
          maxImageSize: 16000000,
        })

        const document = await loadingTask.promise

        if (cancelled) return

        setState({
          document,
          totalPages: document.numPages,
          loading: false,
          error: '',
        })
      } catch {
        if (!cancelled) {
          setState({
            document: null,
            totalPages: 0,
            loading: false,
            error: 'Unable to open the PDF report.',
          })
        }
      }
    }

    void loadDocument()

    return () => {
      cancelled = true

      if (loadingTask) {
        void loadingTask.destroy().catch(() => undefined)
      }
    }
  }, [artifact])

  return state
}
