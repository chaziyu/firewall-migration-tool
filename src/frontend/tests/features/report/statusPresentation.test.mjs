import test from 'node:test'
import assert from 'node:assert/strict'
import { auditSeverityTone, certificateStatusTone } from '../../../src/features/report/presentation/securityAudit.ts'

test('audit severity and certificate status preserve meaningful review semantics', () => {
  for (const severity of ['Critical', 'High', 'error']) assert.equal(auditSeverityTone(severity), 'deny')
  for (const severity of ['Medium', 'Warning', 'warn']) assert.equal(auditSeverityTone(severity), 'warn')
  assert.equal(auditSeverityTone('Info'), 'muted')
  assert.equal(certificateStatusTone('Valid'), 'neutral')
  assert.equal(certificateStatusTone('Expired'), 'deny')
  assert.equal(certificateStatusTone('Expiring Soon'), 'warn')
  assert.equal(certificateStatusTone('Unverified'), 'warn')
  assert.equal(certificateStatusTone('No PEM'), 'muted')
})
