import { expect, it } from 'vitest'
import { formatTcpPorts } from './assessmentStart'

it('shows exact expanded TCP coverage without hiding gaps', () => {
  const ports = [...Array.from({ length: 1000 }, (_, i) => i + 1), 3000, 5000, 8000, 8080, 8443, 8888]
  expect(formatTcpPorts(ports)).toBe('1–1000, 3000, 5000, 8000, 8080, 8443, 8888')
})

it('preserves explicit small lists and does not mutate input', () => {
  const ports = [443, 80, 81]
  expect(formatTcpPorts(ports)).toBe('80, 81, 443')
  expect(ports).toEqual([443, 80, 81])
})

it.each([[], [80, 80], [0], [65536], [1.5], [NaN]].map(ports => ({ ports })))('does not fabricate coverage for invalid input $ports', ({ ports }) => {
  expect(formatTcpPorts(ports)).toBe('Unavailable')
})
