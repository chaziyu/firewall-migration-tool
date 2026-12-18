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
  assert.equal(html.includes('Read Check Point native backup'), !browserRuntime)
  assert.ok(html.includes(`FMC TAR up to ${browserRuntime ? '2' : '4'} GiB`))
  assert.ok(html.includes(`TSF up to ${browserRuntime ? '512' : '200'} MiB`))
  assert.ok(!render({ liveDeviceAccess: false }).includes('Read Check Point native backup'))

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
