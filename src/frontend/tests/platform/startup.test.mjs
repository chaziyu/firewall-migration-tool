import assert from 'node:assert/strict'
import test from 'node:test'

import { getCapabilityRetryDelay, MAX_CAPABILITY_RETRIES } from '../../src/utils/startupRetry.js'

test('capabilities retry delay stays within one startup deadline and retry budget', () => {
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, 0, 1), 1_000)
  assert.equal(getCapabilityRetryDelay(29_500, 30_000, 1, 10), 500)
  assert.equal(getCapabilityRetryDelay(30_000, 30_000, 0, 1), null)
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, MAX_CAPABILITY_RETRIES, 1), null)
})

import { markStartupMilestone } from '../../src/utils/startupTelemetry.js'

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
    assert.equal(performance.getEntriesByName('fwmigrate:trace_disabled_test').length, 1)
    assert.deepEqual(calls, [])
  } finally {
    performance.clearMarks('fwmigrate:trace_disabled_test')
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})
