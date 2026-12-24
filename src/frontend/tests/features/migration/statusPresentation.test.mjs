import test from 'node:test'
import assert from 'node:assert/strict'
import { migrationStatusTone } from '../../../src/features/migration/presentation/workflowHelpers.ts'

test('conversion statuses distinguish ordinary operations from review and blocked evidence', () => {
  for (const status of ['Ready', 'CREATE', 'REUSE', 'CONFIGURE', 'Enabled', 'Offline candidate']) assert.equal(migrationStatusTone(status), 'neutral')
  for (const status of ['Reference only', 'Disabled', 'Skipped']) assert.equal(migrationStatusTone(status), 'muted')
  for (const status of ['Manual', 'Needs input', 'Partial candidate']) assert.equal(migrationStatusTone(status), 'warn')
  assert.equal(migrationStatusTone('Manual', 'UNSUPPORTED'), 'deny')
  assert.equal(migrationStatusTone('Failed'), 'deny')
  assert.equal(migrationStatusTone('Reference only', 'UNSUPPORTED'), 'muted')
})
