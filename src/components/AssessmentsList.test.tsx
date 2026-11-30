import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from '@testing-library/react'
import AssessmentsList from './AssessmentsList'
import type { AssessmentListItem } from '../services/assessments'

afterEach(() => {
  cleanup()
})

function daysAgo(days: number) {
  const date = new Date()
  date.setDate(date.getDate() - days)
  return date.toISOString()
}

const assessments: AssessmentListItem[] = [
  {
    id: 'test-assessment-1',
    reference: 'TEST-001',
    name: 'Network Assessment',
    status: 'Testing',
    lead_analyst: 'test-analyst',
    end_date: null,
    updated_at: daysAgo(1),
  },
  {
    id: 'test-assessment-2',
    reference: 'TEST-002',
    name: 'Web Application Assessment',
    status: 'Finding Review',
    lead_analyst: 'test-analyst',
    end_date: null,
    updated_at: daysAgo(15),
  },
  {
    id: 'test-assessment-3',
    reference: 'TEST-003',
    name: 'Infrastructure Assessment',
    status: 'Draft',
    lead_analyst: 'test-analyst',
    end_date: null,
    updated_at: daysAgo(45),
  },
  {
    id: 'test-assessment-4',
    reference: 'TEST-004',
    name: 'Server Assessment',
    status: 'Ready',
    lead_analyst: 'test-analyst',
    end_date: null,
    updated_at: daysAgo(100),
  },
]

function show(items = assessments) {
  return render(
    <AssessmentsList
      state={{ kind: 'ready', assessments: items }}
      onRetry={vi.fn()}
    />,
  )
}

describe('Assessments listing functionality', () => {
  it('renders actual supplied assessment information', () => {
    show()

    expect(screen.getByText('Network Assessment')).toBeInTheDocument()
    expect(screen.getByText('TEST-001')).toBeInTheDocument()
    expect(
      within(screen.getByRole('table')).getByText('Findings Available'),
    ).toBeInTheDocument()
    expect(screen.getAllByText('test-analyst')).toHaveLength(4)
    expect(screen.getAllByRole('row')).toHaveLength(5)
  })

  it('searches assessment names without case sensitivity', () => {
    show()

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'NETWORK' },
    })

    expect(screen.getByText('Network Assessment')).toBeInTheDocument()
    expect(screen.queryByText('Server Assessment')).not.toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(2)
  })

  it('searches assessment references', () => {
    show()

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'test-002' },
    })

    expect(screen.getByText('Web Application Assessment')).toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(2)
  })

  it('filters by actual assessment stage', () => {
    show()

    fireEvent.change(screen.getByRole('combobox', { name: 'Stage' }), {
      target: { value: 'Finding Review' },
    })

    expect(screen.getByText('Web Application Assessment')).toBeInTheDocument()
    expect(screen.queryByText('Network Assessment')).not.toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(2)
  })

  it('filters by last updated date', () => {
    show()

    fireEvent.change(screen.getByRole('combobox', { name: 'Period' }), {
      target: { value: '7' },
    })

    expect(screen.getByText('Network Assessment')).toBeInTheDocument()
    expect(screen.queryByText('Web Application Assessment')).not.toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(2)
  })

  it('applies search and filters together', () => {
    show()

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'Assessment' },
    })

    fireEvent.change(screen.getByRole('combobox', { name: 'Stage' }), {
      target: { value: 'Finding Review' },
    })

    fireEvent.change(screen.getByRole('combobox', { name: 'Period' }), {
      target: { value: '30' },
    })

    expect(screen.getByText('Web Application Assessment')).toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(2)
  })

  it('preserves summary counts while filtering', () => {
    show()

    const summary = screen.getByRole('region', {
      name: 'Assessment summary',
    })

    const before = summary.textContent

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'Network' },
    })

    expect(summary.textContent).toBe(before)
    expect(screen.getByText('Showing 1–1 of 4 assessments')).toBeInTheDocument()
  })

  it('distinguishes no matching results from an empty assessment list', () => {
    show()

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'nonexistent-assessment' },
    })

    expect(screen.getByText('No matching assessments')).toBeInTheDocument()
    expect(screen.getByRole('searchbox')).toBeInTheDocument()
    expect(screen.queryByText('No assessments yet')).not.toBeInTheDocument()
    expect(screen.getByText('Showing 0 of 4 assessments')).toBeInTheDocument()
  })

  it('restores all records when filters are reset', () => {
    show()

    const stage = screen.getByRole('combobox', { name: 'Stage' })

    fireEvent.change(stage, {
      target: { value: 'Draft' },
    })

    fireEvent.change(stage, {
      target: { value: 'all' },
    })

    expect(screen.getAllByRole('row')).toHaveLength(5)
  })

  it('preserves the supplied most recently updated ordering', () => {
    show()

    const rows = within(screen.getByRole('table')).getAllByRole('row')

    expect(rows[1]).toHaveTextContent('Network Assessment')
    expect(rows[2]).toHaveTextContent('Web Application Assessment')
    expect(rows[3]).toHaveTextContent('Infrastructure Assessment')
    expect(rows[4]).toHaveTextContent('Server Assessment')
  })

  it('preserves the approved empty assessment state', () => {
    show([])

    expect(screen.getByText('My Assessments')).toBeInTheDocument()
    expect(screen.getByText('No assessments yet')).toBeInTheDocument()
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()

    const summary = screen.getByRole('region', {
      name: 'Assessment summary',
    })

    expect(within(summary).getAllByText('0')).toHaveLength(4)
  })
})


const paginatedAssessments: AssessmentListItem[] = Array.from(
  { length: 25 },
  (_, index) => ({
    id: `pagination-${index + 1}`,
    reference: `PAGE-${String(index + 1).padStart(3, '0')}`,
    name: `${index < 15 ? 'Network' : 'Server'} Assessment ${index + 1}`,
    status: index < 15 ? 'Testing' : 'Draft',
    lead_analyst: 'test-analyst',
    end_date: null,
    updated_at: daysAgo(index < 15 ? 1 : 45),
  }),
)

describe('Assessment pagination', () => {
  const pagination = () =>
    screen.getByRole('navigation', {
      name: 'Assessment pagination',
    })

  const next = () =>
    within(pagination()).getByRole('button', { name: 'Next' })

  const previous = () =>
    within(pagination()).getByRole('button', { name: 'Previous' })

  const pageButton = (number: number) =>
    within(pagination()).getByRole('button', {
      name: `Page ${number}`,
    })

  const rows = () =>
    within(screen.getByRole('table')).getAllByRole('row').slice(1)

  it('displays only ten assessments on the initial page', () => {
    show(paginatedAssessments)

    expect(rows()).toHaveLength(10)
    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(rows()[9]).toHaveTextContent('PAGE-010')
    expect(screen.queryByText('PAGE-011')).not.toBeInTheDocument()
    expect(screen.getByText('Showing 1–10 of 25 assessments'))
      .toBeInTheDocument()
    expect(previous()).toBeDisabled()
    expect(next()).toBeEnabled()
    expect(pageButton(1)).toHaveAttribute('aria-current', 'page')
  })

  it('navigates to the next page without changing record order', () => {
    show(paginatedAssessments)
    fireEvent.click(next())

    expect(rows()).toHaveLength(10)
    expect(rows()[0]).toHaveTextContent('PAGE-011')
    expect(rows()[9]).toHaveTextContent('PAGE-020')
    expect(screen.getByText('Showing 11–20 of 25 assessments'))
      .toBeInTheDocument()
    expect(pageButton(2)).toHaveAttribute('aria-current', 'page')
  })

  it('returns to the previous page', () => {
    show(paginatedAssessments)
    fireEvent.click(next())
    fireEvent.click(previous())

    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(previous()).toBeDisabled()
  })

  it('displays remaining records on the last page', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(3))

    expect(rows()).toHaveLength(5)
    expect(rows()[0]).toHaveTextContent('PAGE-021')
    expect(rows()[4]).toHaveTextContent('PAGE-025')
    expect(screen.getByText('Showing 21–25 of 25 assessments'))
      .toBeInTheDocument()
    expect(next()).toBeDisabled()
    expect(previous()).toBeEnabled()
    expect(pageButton(3)).toHaveAttribute('aria-current', 'page')
  })

  it('opens a selected page directly', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(2))

    expect(rows()[0]).toHaveTextContent('PAGE-011')
    expect(pageButton(2)).toHaveAttribute('aria-current', 'page')
  })

  it('resets pagination when the search changes', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(2))

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'Network' },
    })

    expect(rows()).toHaveLength(10)
    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(pageButton(1)).toHaveAttribute('aria-current', 'page')

    fireEvent.click(next())
    expect(rows()).toHaveLength(5)
    expect(rows()[0]).toHaveTextContent('PAGE-011')
    expect(next()).toBeDisabled()
  })

  it('resets pagination when the stage changes', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(2))

    fireEvent.change(screen.getByRole('combobox', { name: 'Stage' }), {
      target: { value: 'Testing' },
    })

    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(pageButton(1)).toHaveAttribute('aria-current', 'page')

    fireEvent.click(next())
    expect(rows()).toHaveLength(5)
    expect(next()).toBeDisabled()
  })

  it('resets pagination when the period changes', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(2))

    fireEvent.change(screen.getByRole('combobox', { name: 'Period' }), {
      target: { value: '7' },
    })

    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(pageButton(1)).toHaveAttribute('aria-current', 'page')

    fireEvent.click(next())
    expect(rows()).toHaveLength(5)
    expect(next()).toBeDisabled()
  })

  it('preserves summary counts during pagination and filtering', () => {
    show(paginatedAssessments)

    const summary = screen.getByRole('region', {
      name: 'Assessment summary',
    })

    const before = summary.textContent

    fireEvent.click(next())
    expect(summary.textContent).toBe(before)

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'Network' },
    })

    expect(summary.textContent).toBe(before)
  })

  it('hides pagination when no assessments match', () => {
    show(paginatedAssessments)
    fireEvent.click(next())

    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'nonexistent-assessment' },
    })

    expect(screen.getByText('No matching assessments'))
      .toBeInTheDocument()
    expect(screen.queryByRole('navigation', {
      name: 'Assessment pagination',
    })).not.toBeInTheDocument()
    expect(screen.getByText('Showing 0 of 25 assessments'))
      .toBeInTheDocument()
  })

  it('hides pagination when exactly ten records match', () => {
    show(paginatedAssessments)

    fireEvent.change(screen.getByRole('combobox', { name: 'Stage' }), {
      target: { value: 'Draft' },
    })

    expect(rows()).toHaveLength(10)
    expect(rows()[0]).toHaveTextContent('PAGE-016')
    expect(screen.queryByRole('navigation', {
      name: 'Assessment pagination',
    })).not.toBeInTheDocument()
  })

  it('hides pagination when fewer than ten records exist', () => {
    show(assessments)

    expect(rows()).toHaveLength(4)
    expect(screen.queryByRole('navigation', {
      name: 'Assessment pagination',
    })).not.toBeInTheDocument()
  })

  it('restores the first page after clearing a filter', () => {
    show(paginatedAssessments)
    fireEvent.click(pageButton(3))

    const search = screen.getByRole('searchbox')

    fireEvent.change(search, {
      target: { value: 'Server' },
    })

    expect(rows()).toHaveLength(10)

    fireEvent.change(search, {
      target: { value: '' },
    })

    expect(rows()[0]).toHaveTextContent('PAGE-001')
    expect(pageButton(1)).toHaveAttribute('aria-current', 'page')
    expect(screen.getByText('Showing 1–10 of 25 assessments'))
      .toBeInTheDocument()
  })
})
