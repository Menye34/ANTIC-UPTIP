import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from '@testing-library/react'
import AnalystShell from './AnalystShell'

afterEach(cleanup)

function show(options: {
  assessmentsListActive?: boolean
  createActive?: boolean
  scopeOverview?: string
  testingPath?: string
  findingsPath?: string
  reportPath?: string
} = {}) {
  render(
    <AnalystShell
      displayName="test-analyst"
      initials="TA"
      signingOut={false}
      onSignOut={vi.fn()}
      {...options}
    >
      <main>Workspace content</main>
    </AnalystShell>,
  )

  return within(
    screen.getByRole('navigation', {
      name: 'Analyst workspace',
    }),
  )
}

describe('Analyst workspace navigation', () => {
  it('connects Assessments to the listing page', () => {
    const nav = show()

    expect(nav.getByRole('link', {
      name: 'Assessments',
    })).toHaveAttribute('href', '/analyst/assessments')
  })

  it('highlights Dashboard on the dashboard page', () => {
    const nav = show()

    expect(nav.getByRole('link', {
      name: 'Dashboard',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Assessments',
    })).not.toHaveAttribute('aria-current')
  })

  it('highlights Assessments instead of Dashboard on the listing page', () => {
    const nav = show({ assessmentsListActive: true })

    expect(nav.getByRole('link', {
      name: 'Assessments',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Dashboard',
    })).not.toHaveAttribute('aria-current')
  })

  it('expands the Assessments submenu independently', () => {
    const nav = show({ assessmentsListActive: true })

    const toggle = nav.getByRole('button', {
      name: 'Expand Assessments menu',
    })

    expect(toggle).toHaveAttribute('aria-expanded', 'false')

    expect(nav.queryByRole('link', {
      name: 'Create Assessment',
    })).not.toBeInTheDocument()

    fireEvent.click(toggle)

    expect(toggle).toHaveAttribute('aria-expanded', 'true')

    expect(nav.getByRole('link', {
      name: 'Create Assessment',
    })).toHaveAttribute('href', '/analyst/assessments/new')

    expect(nav.getByRole('link', {
      name: 'Assessments',
    })).toHaveAttribute('aria-current', 'page')
  })

  it('collapses the Assessments submenu', () => {
    const nav = show({ assessmentsListActive: true })

    fireEvent.click(nav.getByRole('button', {
      name: 'Expand Assessments menu',
    }))

    fireEvent.click(nav.getByRole('button', {
      name: 'Collapse Assessments menu',
    }))

    expect(nav.queryByRole('link', {
      name: 'Create Assessment',
    })).not.toBeInTheDocument()
  })

  it('opens and highlights the submenu on Create Assessment', () => {
    const nav = show({ createActive: true })

    expect(nav.getByRole('button', {
      name: 'Collapse Assessments menu',
    })).toHaveAttribute('aria-expanded', 'true')

    expect(nav.getByRole('link', {
      name: 'Create Assessment',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Dashboard',
    })).not.toHaveAttribute('aria-current')
  })

  it('preserves existing scope navigation', () => {
    const nav = show({
      scopeOverview: '/analyst/assessments/test-id',
    })

    expect(nav.getByRole('link', {
      name: 'Authorized Scope',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Assessment Targets',
    })).toHaveAttribute(
      'href',
      '/analyst/assessments/test-id/targets',
    )
  })

  it('preserves existing testing navigation', () => {
    const nav = show({
      testingPath: '/analyst/assessments/test-id/testing',
    })

    expect(nav.getByRole('link', {
      name: 'Testing',
    })).toHaveAttribute('aria-current', 'page')
  })

  it('preserves existing findings navigation', () => {
    const nav = show({
      findingsPath: '/analyst/assessments/test-id/findings',
    })

    expect(nav.getByRole('link', {
      name: 'Findings',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Report',
    })).toHaveAttribute(
      'href',
      '/analyst/assessments/test-id/reports',
    )
  })

  it('preserves existing report navigation', () => {
    const nav = show({
      reportPath: '/analyst/assessments/test-id/reports',
    })

    expect(nav.getByRole('link', {
      name: 'Report',
    })).toHaveAttribute('aria-current', 'page')

    expect(nav.getByRole('link', {
      name: 'Findings',
    })).toHaveAttribute(
      'href',
      '/analyst/assessments/test-id/findings',
    )
  })
})
