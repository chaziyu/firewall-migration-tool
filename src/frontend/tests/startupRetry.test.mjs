import assert from 'node:assert/strict'
import test from 'node:test'

import { getCapabilityRetryDelay, MAX_CAPABILITY_RETRIES } from '../src/utils/startupRetry.js'

test('capabilities retry delay stays within one startup deadline and retry budget', () => {
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, 0, 1), 1_000)
  assert.equal(getCapabilityRetryDelay(29_500, 30_000, 1, 10), 500)
  assert.equal(getCapabilityRetryDelay(30_000, 30_000, 0, 1), null)
  assert.equal(getCapabilityRetryDelay(1_000, 30_000, MAX_CAPABILITY_RETRIES, 1), null)
})
