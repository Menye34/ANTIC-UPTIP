import { useEffect, useRef, useState } from 'react'
import type { PDFDocumentProxy, RenderTask } from 'pdfjs-dist'

type PdfReportPageProps = {
  document: PDFDocumentProxy
  pageNumber: number
}

export default function PdfReportPage({
  document,
  pageNumber,
}: PdfReportPageProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false
    let renderTask: RenderTask | undefined

    setLoading(true)
    setError('')

    async function renderPage() {
      try {
        const page = await document.getPage(pageNumber)

        if (cancelled) return

        const canvas = canvasRef.current
        if (!canvas) return

        const baseViewport = page.getViewport({ scale: 1 })
        const displayScale = 760 / baseViewport.width
        const viewport = page.getViewport({ scale: displayScale })
        const pixelRatio = Math.min(window.devicePixelRatio || 1, 2)

        canvas.width = Math.ceil(viewport.width * pixelRatio)
        canvas.height = Math.ceil(viewport.height * pixelRatio)
        canvas.style.width = '100%'
        canvas.style.height = 'auto'

        renderTask = page.render({
          canvas,
          viewport,
          annotationMode: 0,
          transform: [
            pixelRatio, 0, 0, pixelRatio, 0, 0,
          ],
          background: '#ffffff',
        })

        await renderTask.promise

        if (!cancelled) {
          setLoading(false)
        }
      } catch {
        if (!cancelled) {
          setError('Unable to render this PDF page.')
          setLoading(false)
        }
      }
    }

    void renderPage()

    return () => {
      cancelled = true
      renderTask?.cancel()
    }
  }, [document, pageNumber])

  return (
    <div className="report-pdf-page">
      {loading && (
        <p role="status">Rendering PDF page...</p>
      )}

      {error && (
        <p role="alert">{error}</p>
      )}

      <canvas
        ref={canvasRef}
        aria-label={'PDF page ' + pageNumber}
        hidden={loading || Boolean(error)}
      />
    </div>
  )
}
