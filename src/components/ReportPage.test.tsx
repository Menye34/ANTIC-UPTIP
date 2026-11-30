import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import ReportPage from './ReportPage'
import type {
  GeneratedReport,
  ReportFormat,
  ReportType,
} from './ReportPage'

afterEach(() => {
  cleanup()
})

const reportTypes: ReportType[] = [
  'comprehensive',
  'executive_summary',
  'technical_findings',
]

const formats: ReportFormat[] = [
  'PDF',
  'HTML',
  'DOCX',
]

const combinations = reportTypes.flatMap(type =>
  formats.map(format => ({ type, format })),
)

function generatedReport(
  format: ReportFormat = 'PDF',
  type: ReportType = 'comprehensive',
): GeneratedReport {
  return {
    id: 'synthetic-report',
    name: 'Synthetic Security Assessment Report',
    type,
    format,
    generatedAt: '2026-11-26T10:00:00Z',
  }
}

it('renders the initial empty state and default selections', () => {
  render(<ReportPage onGenerate={vi.fn()} />)

  expect(
    screen.getByRole('heading', { name: 'Report' }),
  ).toBeVisible()

  expect(
    screen.getByLabelText('Report Type'),
  ).toHaveValue('comprehensive')

  expect(
    screen.getByRole('radio', { name: 'PDF' }),
  ).toBeChecked()

  expect(
    screen.getByText('No report generated yet'),
  ).toBeVisible()

  expect(
    screen.getByRole('button', { name: 'Generate Report' }),
  ).toBeEnabled()

  expect(
    screen.queryByRole('button', { name: 'Preview Report' }),
  ).not.toBeInTheDocument()

  expect(
    screen.queryByRole('button', { name: 'Download Report' }),
  ).not.toBeInTheDocument()
})

it.each(combinations)(
  'generates the selected $type report in $format format',
  ({ type, format }) => {
    const generate = vi.fn()

    render(<ReportPage onGenerate={generate} />)

    fireEvent.change(
      screen.getByLabelText('Report Type'),
      { target: { value: type } },
    )

    fireEvent.click(
      screen.getByRole('radio', { name: format }),
    )

    expect(
      screen.getByRole('radio', { name: format }),
    ).toBeChecked()

    fireEvent.click(
      screen.getByRole('button', { name: 'Generate Report' }),
    )

    expect(generate).toHaveBeenCalledTimes(1)
    expect(generate).toHaveBeenCalledWith(type, format)
  },
)

it.each(formats)(
  'previews and downloads the generated %s report',
  format => {
    const report = generatedReport(format)
    const preview = vi.fn()
    const download = vi.fn()

    render(
      <ReportPage
        report={report}
        onPreview={preview}
        onDownload={download}
      />,
    )

    const generated = screen.getByRole('region', {
      name: 'Generated Report',
    })

    expect(
      within(generated).getByText(report.name),
    ).toBeVisible()

    expect(
      within(generated).getByText(format),
    ).toBeVisible()

    expect(
      within(generated).getByText('Generated'),
    ).toBeVisible()

    const previewButton = within(generated).getByRole(
      'button',
      { name: 'Preview Report' },
    )

    const downloadButton = within(generated).getByRole(
      'button',
      { name: 'Download Report' },
    )

    expect(previewButton).toBeEnabled()
    expect(downloadButton).toBeEnabled()

    fireEvent.click(previewButton)
    fireEvent.click(downloadButton)

    expect(preview).toHaveBeenCalledTimes(1)
    expect(preview).toHaveBeenCalledWith(report)

    expect(download).toHaveBeenCalledTimes(1)
    expect(download).toHaveBeenCalledWith(report)
  },
)

it('initializes selections from the saved report', () => {
  render(
    <ReportPage
      report={generatedReport('DOCX', 'technical_findings')}
    />,
  )

  expect(
    screen.getByLabelText('Report Type'),
  ).toHaveValue('technical_findings')

  expect(
    screen.getByRole('radio', { name: 'DOCX' }),
  ).toBeChecked()
})

it('preserves selections during the generation lifecycle', () => {
  const generate = vi.fn()

  const { rerender } = render(
    <ReportPage onGenerate={generate} />,
  )

  fireEvent.change(
    screen.getByLabelText('Report Type'),
    { target: { value: 'executive_summary' } },
  )

  fireEvent.click(
    screen.getByRole('radio', { name: 'HTML' }),
  )

  fireEvent.click(
    screen.getByRole('button', { name: 'Generate Report' }),
  )

  rerender(
    <ReportPage
      onGenerate={generate}
      generating
    />,
  )

  expect(
    screen.getByLabelText('Report Type'),
  ).toHaveValue('executive_summary')

  expect(
    screen.getByRole('radio', { name: 'HTML' }),
  ).toBeChecked()

  rerender(
    <ReportPage
      onGenerate={generate}
      report={generatedReport('HTML', 'executive_summary')}
    />,
  )

  expect(
    screen.getByLabelText('Report Type'),
  ).toHaveValue('executive_summary')

  expect(
    screen.getByRole('radio', { name: 'HTML' }),
  ).toBeChecked()

  expect(generate).toHaveBeenCalledTimes(1)
  expect(generate).toHaveBeenCalledWith(
    'executive_summary',
    'HTML',
  )
})

it('disables report controls while generation is active', () => {
  const generate = vi.fn()
  const preview = vi.fn()
  const download = vi.fn()

  render(
    <ReportPage
      report={generatedReport()}
      generating
      onGenerate={generate}
      onPreview={preview}
      onDownload={download}
    />,
  )

  expect(
    screen.getByLabelText('Report Type'),
  ).toBeDisabled()

  for (const format of formats) {
    expect(
      screen.getByRole('radio', { name: format }),
    ).toBeDisabled()
  }

  const button = screen.getByRole('button', {
    name: 'Generating…',
  })

  expect(button).toBeDisabled()

  expect(
    screen.getByRole('button', { name: 'Preview Report' }),
  ).toBeDisabled()

  expect(
    screen.getByRole('button', { name: 'Download Report' }),
  ).toBeDisabled()

  fireEvent.click(button)

  expect(generate).not.toHaveBeenCalled()
})

it('displays a report generation error', () => {
  render(
    <ReportPage
      onGenerate={vi.fn()}
      generationError="Unable to generate the report."
    />,
  )

  expect(
    screen.getByRole('alert'),
  ).toHaveTextContent('Unable to generate the report.')

  expect(
    screen.getByRole('button', { name: 'Generate Report' }),
  ).toBeEnabled()
})

it('disables actions when their handlers are unavailable', () => {
  render(
    <ReportPage report={generatedReport('DOCX')} />,
  )

  expect(
    screen.getByRole('button', { name: 'Generate Report' }),
  ).toBeDisabled()

  expect(
    screen.getByRole('button', { name: 'Preview Report' }),
  ).toBeDisabled()

  expect(
    screen.getByRole('button', { name: 'Download Report' }),
  ).toBeDisabled()
})
