import assert from 'node:assert/strict'
import test from 'node:test'

import { getCapabilityRetryDelay, MAX_CAPABILITY_RETRIES } from '../../src/utils/startupRetry.js'

test('capabilities retry delay stays within one startup deadline and retry budget', () => {
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, 0, 1), 1_000)
  assert.equal(getCapabilityRetryDelay(29_500, 30_000, 1, 10), 500)
  assert.equal(getCapabilityRetryDelay(30_000, 30_000, 0, 1), null)
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, MAX_CAPABILITY_RETRIES, 1), null)
})

import { initializeStartupTelemetry, markStartupMilestone } from '../../src/platform/desktop/startupTelemetry.ts'

test('startup milestone is marked once and sent only through the native bridge', async () => {
  const originalWindow = globalThis.window
  const calls = []
  globalThis.window = {
    pywebview: {
      api: {
        startup_trace_enabled: true,
        startup_mark: async (name) => {
          calls.push(name)
          return true
        },
      },
    },
  }
  try {
    performance.clearMarks('fwmigrate:test_milestone')
    markStartupMilestone('test_milestone')
    markStartupMilestone('test_milestone')
    await Promise.resolve()
    assert.equal(performance.getEntriesByName('fwmigrate:test_milestone').length, 1)
    assert.deepEqual(calls, ['test_milestone'])
  } finally {
    performance.clearMarks('fwmigrate:test_milestone')
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('startup milestone does not cross the native bridge when tracing is disabled', async () => {
  const originalWindow = globalThis.window
  const calls = []
  globalThis.window = {
    pywebview: {
      api: {
        startup_trace_enabled: false,
        startup_mark: async (name) => calls.push(name),
      },
    },
  }
  try {
    performance.clearMarks('fwmigrate:trace_disabled_test')
    markStartupMilestone('trace_disabled_test')
    await Promise.resolve()
    assert.equal(performance.getEntriesByName('fwmigrate:trace_disabled_test').length, 0)
    assert.deepEqual(calls, [])
  } finally {
    performance.clearMarks('fwmigrate:trace_disabled_test')
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('web and disabled tracing do not mark milestones or install observers; delayed desktop bridge does', async () => {
  const originalWindow = globalThis.window
  const originalObserver = globalThis.PerformanceObserver
  const calls = []
  const marks = ['web_startup_test', 'disabled_startup_test', 'frontend_runtime_initialized', 'first_paint']
  let observerCount = 0
  let disconnected = false
  let onPaint
  globalThis.PerformanceObserver = class {
    constructor(callback) { observerCount++; onPaint = callback }
    observe(options) { assert.deepEqual(options, { type: 'paint', buffered: true }) }
    disconnect() { disconnected = true }
  }
  try {
    for (const name of marks) performance.clearMarks(`fwmigrate:${name}`)
    const browser = new EventTarget()
    globalThis.window = browser
    initializeStartupTelemetry()
    markStartupMilestone('web_startup_test')
    assert.equal(performance.getEntriesByName('fwmigrate:web_startup_test').length, 0)
    assert.equal(observerCount, 0)
    browser.pywebview = { api: { startup_trace_enabled: false, startup_mark: async (name) => calls.push(name) } }
    browser.dispatchEvent(new Event('pywebviewready'))
    initializeStartupTelemetry()
    markStartupMilestone('disabled_startup_test')
    assert.equal(performance.getEntriesByName('fwmigrate:disabled_startup_test').length, 0)
    assert.equal(observerCount, 0)
    assert.deepEqual(calls, [])

    const desktop = new EventTarget()
    globalThis.window = desktop
    initializeStartupTelemetry()
    desktop.pywebview = { api: { startup_trace_enabled: true, startup_mark: async (name) => calls.push(name) } }
    desktop.dispatchEvent(new Event('pywebviewready'))
    initializeStartupTelemetry()
    assert.equal(observerCount, 1)
    onPaint({ getEntries: () => [{ name: 'first-contentful-paint' }] })
    markStartupMilestone('first_paint')
    await Promise.resolve()
    assert.deepEqual(calls, ['frontend_runtime_initialized', 'first_paint'])
    assert.equal(performance.getEntriesByName('fwmigrate:first_paint').length, 1)
    assert.equal(disconnected, true)
  } finally {
    for (const name of marks) performance.clearMarks(`fwmigrate:${name}`)
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
    if (originalObserver === undefined) delete globalThis.PerformanceObserver
    else globalThis.PerformanceObserver = originalObserver
  }
})
