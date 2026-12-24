import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
const browserRuntime = process.env.VITE_BROWSER_RUNTIME === '1'
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('archive intake keeps Check Point local and uses runtime-specific limits', async () => {
  const { SourceIntakeView } = await vite.load('/src/features/source/SourceIntakeView.tsx')
  const props = {
    view: 'report', backendStartupState: 'ready', file: null, loading: false, error: null,
    tsfProgress: null, backupSelection: null, maxUploadMb: 512, tsfMaxZipMb: 200,
    maxConfigUploadBytes: 512 * 1024 ** 2, liveDeviceAccess: true,
    collectVendors: null, collectVendorsError: null, activeCollectVendor: undefined,
    onRetryBackend() {}, onBackupSelectionChange() {}, onSelectCollectVendor() {},
    onCollected() {}, onSelectFile() {}, onCancelArchive() {}, onRetry() {}, onSwitchView() {},
  }
  const render = overrides => renderToStaticMarkup(createElement(SourceIntakeView, { ...props, ...overrides }))
  const html = render({})
  assert.ok(html.includes('Select configuration source'))
  assert.ok(html.indexOf('Select configuration source') < html.indexOf('class="dropzone"'))
  assert.match(html, /type="radio"[^>]*checked[^>]*value="auto"|type="radio"[^>]*value="auto"[^>]*checked/)
  assert.equal(html.includes('Config · Native backup'), true)
  assert.ok(!html.includes('Open FMC TAR directly'))
  assert.ok(!html.includes('Read Check Point native backup'))
  assert.ok(html.includes('FMC TAR up to 4 GiB'))
  assert.ok(html.includes('TSF up to 200 MiB'))
  const starting = render({ backendStartupState: 'starting', offlineBackupEnabled: true, liveDeviceAccess: false })
  assert.ok(starting.includes('Cisco FMC') && starting.includes('PA TSF') && starting.includes('Config · Native backup'))
  assert.ok(!render({ liveDeviceAccess: false }).includes('Config · Native backup'))

  const progress = render({ file: new File(['archive'], 'archive.tgz'), loading: true,
    tsfProgress: { progress: 0, message: 'Mounting local archive…', indeterminate: true } })
  assert.equal(progress.includes('>Cancel</button>'), browserRuntime)
  const fmcProgress = render({ file: new File(['archive'], 'archive.tar'), loading: true,
    tsfProgress: { progress: 0, message: 'Indexing FMC archive…', indeterminate: true } })
  assert.ok(fmcProgress.includes('>Cancel</button>'))
  const nativeProgress = render({ nativeArchiveName: 'archive.tar', loading: true,
    tsfProgress: { progress: 0, message: 'Indexing FMC archive…', indeterminate: true } })
  assert.ok(nativeProgress.includes('archive.tar'))
  assert.ok(nativeProgress.includes('>Cancel</button>'))
  assert.ok(!nativeProgress.includes('class="dropzone"'))
})


test('source selection distinguishes backup formats and preserves automatic detection', async () => {
  const { acceptsReadSourceFile, readSourceVendor } = await vite.load('/src/features/source/autoDetect.ts')
  assert.ok(acceptsReadSourceFile('auto', 'export.json'))
  assert.ok(acceptsReadSourceFile('fmc_backup', 'backup.TAR'))
  assert.ok(!acceptsReadSourceFile('fmc_backup', 'backup.tgz'))
  assert.ok(acceptsReadSourceFile('tsf', 'support.tar.gz'))
  assert.ok(!acceptsReadSourceFile('tsf', 'backup.tar'))
  assert.ok(acceptsReadSourceFile('checkpoint', 'initial'))
  assert.ok(acceptsReadSourceFile('checkpoint', 'initial_14.2v1'))
  assert.ok(acceptsReadSourceFile('checkpoint', 'backup.tgz', true))
  assert.ok(acceptsReadSourceFile('checkpoint', 'backup.ZIP', true))
  assert.ok(!acceptsReadSourceFile('checkpoint', 'backup.zip', false))
  assert.ok(!acceptsReadSourceFile('checkpoint', 'backup.tgz', false))
  assert.ok(acceptsReadSourceFile('juniper_srx', 'router.conf'))
  assert.equal(readSourceVendor('juniper_srx'), 'juniper_srx')
  assert.equal(readSourceVendor('fmc_backup'), 'auto')
  assert.equal(readSourceVendor('auto'), 'auto')
})
