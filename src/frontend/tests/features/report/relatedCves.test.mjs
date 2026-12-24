import test from 'node:test'
import assert from 'node:assert/strict'
import { createHookHarness, loadSourceReport, nodes } from '../../support/testHelpers.mjs'
import {
  VENDOR_CVE_MAPPINGS,
  filterAndSortCves,
  formatCveDate,
  getVendorCveMapping,
  isSafeHttpsUrl,
} from '../../../src/features/report/cve/cveFilters.ts'

const SAMPLE_RECORDS = [
  {
    id: 'CVE-2026-10002',
    vendorId: 'palo-alto',
    title: 'PAN-OS GlobalProtect vulnerability',
    cvss: 8.1,
    cvssVersion: '3.1',
    kev: false,
    published: '2026-12-21T00:00:00Z',
    cvePublished: '2026-12-21T00:00:00Z',
    modified: null,
    activityAt: null,
    productLabel: 'PAN-OS',
    advisory: null,
    source: 'Palo Alto PSIRT',
    impactLabel: 'Affected',
    advisoryUrl: 'https://www.cve.org/CVERecord?id=CVE-2026-10002',
    references: [],
  },
  {
    id: 'CVE-2026-10001',
    vendorId: 'palo-alto',
    title: 'PAN-OS authentication vulnerability',
    cvss: 9.8,
    cvssVersion: '3.1',
    kev: false,
    published: '2026-12-23T00:00:00Z',
    cvePublished: '2026-12-23T00:00:00Z',
    modified: null,
    activityAt: null,
    productLabel: 'PAN-OS',
    advisory: null,
    source: 'Palo Alto PSIRT',
    impactLabel: 'Affected',
    advisoryUrl: 'https://www.cve.org/CVERecord?id=CVE-2026-10001',
    references: [],
  },
  {
    id: 'CVE-2026-10004',
    vendorId: 'palo-alto',
    title: 'Other Palo Alto product issue',
    cvss: null,
    cvssVersion: null,
    kev: false,
    published: '2026-12-23T00:00:00Z',
    cvePublished: '2026-12-23T00:00:00Z',
    modified: null,
    activityAt: null,
    productLabel: 'Idira PAM',
    advisory: null,
    source: 'Palo Alto PSIRT',
    impactLabel: 'Affected',
    advisoryUrl: 'https://www.cve.org/CVERecord?id=CVE-2026-10004',
    references: [],
  },
  {
    id: 'CVE-2026-10003',
    vendorId: 'fortinet',
    title: 'FortiOS issue',
    cvss: 6.5,
    cvssVersion: '3.1',
    kev: false,
    published: '2026-12-18T00:00:00Z',
    cvePublished: '2026-12-18T00:00:00Z',
    modified: null,
    activityAt: null,
    productLabel: 'FortiOS',
    advisory: null,
    source: 'FortiGuard PSIRT',
    impactLabel: 'Affected',
    advisoryUrl: 'https://www.cve.org/CVERecord?id=CVE-2026-10003',
    references: [],
  },
]

test('vendor mapping covers all 6 vendors and handles unsupported vendors', () => {
  assert.deepEqual(Object.keys(VENDOR_CVE_MAPPINGS), [
    'fortigate', 'palo_alto', 'juniper_srx', 'checkpoint', 'cisco_asa', 'cisco_ftd',
  ])
  assert.equal(getVendorCveMapping('palo_alto').monitorVendorId, 'palo-alto')
  assert.equal(getVendorCveMapping('fortigate').monitorVendorId, 'fortinet')
  assert.equal(getVendorCveMapping('juniper_srx').monitorVendorId, 'juniper')
  assert.equal(getVendorCveMapping('checkpoint').monitorVendorId, 'checkpoint')
  assert.equal(getVendorCveMapping('cisco_asa').monitorVendorId, 'cisco')
  assert.equal(getVendorCveMapping('cisco_ftd').monitorVendorId, 'cisco')
  assert.equal(getVendorCveMapping('unknown_vendor'), null)
})

test('product, severity, sorting and URL validation behave as specified', () => {
  const mapping = getVendorCveMapping('palo_alto')
  const preferred = filterAndSortCves(SAMPLE_RECORDS, mapping, {
    productMode: 'preferred',
    severity: 'all',
    query: '',
    sortCol: 'date',
    sortAsc: false,
  })
  assert.deepEqual(preferred.map((r) => r.id), ['CVE-2026-10001', 'CVE-2026-10002'])

  const allVendor = filterAndSortCves(SAMPLE_RECORDS, mapping, {
    productMode: 'all',
    severity: 'all',
    query: '',
    sortCol: 'date',
    sortAsc: false,
  })
  // Equal dates: CVSS 9.8 before unknown (null)
  assert.deepEqual(allVendor.map((r) => r.id), ['CVE-2026-10001', 'CVE-2026-10004', 'CVE-2026-10002'])

  const critical = filterAndSortCves(SAMPLE_RECORDS, mapping, {
    productMode: 'all',
    severity: 'critical',
    query: '',
    sortCol: 'date',
    sortAsc: false,
  })
  assert.deepEqual(critical.map((r) => r.id), ['CVE-2026-10001'])

  const unknown = filterAndSortCves(SAMPLE_RECORDS, mapping, {
    productMode: 'all',
    severity: 'unknown',
    query: '',
    sortCol: 'date',
    sortAsc: false,
  })
  assert.deepEqual(unknown.map((r) => r.id), ['CVE-2026-10004'])

  assert.equal(formatCveDate(SAMPLE_RECORDS[1]), '23 Dec')
  assert.equal(isSafeHttpsUrl('https://www.cve.org/CVERecord?id=CVE-2026-10001'), true)
  assert.equal(isSafeHttpsUrl('http://example.com'), false)
  assert.equal(isSafeHttpsUrl('javascript:alert(1)'), false)
})

test('SourceReport exposes Related CVEs tab under Overview lazily', () => {
  const { hooks, resetCursor } = createHookHarness()
  const { SourceReport } = loadSourceReport(hooks)
  const data = {
    vendor: 'checkpoint',
    sections: { policies: [{ name: 'Allow' }] },
  }
  const render = () => {
    resetCursor()
    return nodes(SourceReport({
      data,
      activeSection: 'Overview',
      exportStatus: '',
    }))
  }
  let tree = render()
  const cveTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Related CVEs')
  assert.ok(cveTab)
  assert.ok(!tree.some((n) => n.type === 'RelatedCvesPanel'))
  cveTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'RelatedCvesPanel'))
})
