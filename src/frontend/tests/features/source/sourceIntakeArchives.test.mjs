import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createHookHarness, createSharedVite, loadCjs } from '../../support/testHelpers.mjs'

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
  assert.ok(html.includes('browse files'))
  assert.ok(html.includes('drop-illustration'))
  assert.ok(!html.includes('drop-upload-icon'))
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
  assert.match(fmcProgress, /class="secondary-button button-compact"[^>]*>Cancel<\/button>/)
  const nativeProgress = render({ nativeArchiveName: 'archive.tar', loading: true,
    tsfProgress: { progress: 0, message: 'Indexing FMC archive…', indeterminate: true } })
  assert.ok(nativeProgress.includes('archive.tar'))
  assert.match(nativeProgress, /class="secondary-button button-compact"[^>]*>Cancel<\/button>/)
  assert.ok(nativeProgress.includes('selected-file-icon'))
  assert.ok(!nativeProgress.includes('class="dropzone"'))
})


test('source selection distinguishes backup formats and preserves automatic detection', async () => {
  const { acceptsReadSourceFile, readSourceFileAccept, readSourceVendor } = await vite.load('/src/features/source/autoDetect.ts')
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
  assert.equal(readSourceFileAccept('fortigate'), '.conf,.cfg,.txt,.json')
  assert.ok(acceptsReadSourceFile('fortigate', 'firewall.CONF'))
  assert.ok(!acceptsReadSourceFile('fortigate', 'firewall.pdf'))
  assert.equal(readSourceFileAccept('checkpoint', true), '.zip,.tgz,.tar.gz')
  assert.equal(readSourceVendor('juniper_srx'), 'juniper_srx')
  assert.equal(readSourceVendor('fmc_backup'), 'auto')
  assert.equal(readSourceVendor('auto'), 'auto')
})


test('cancelled FMC revision retains the staged archive and ignores the late result', async () => {
  for (const browser of [false, true]) {
    const harness = createHookHarness()
    const catalog = { backup_id: 'catalog', archive_groups: 1, revisions: [] }
    const deleted = []
    const reads = []
    const { useSourceIntake } = loadCjs('../src/features/source/hooks/useSourceIntake.ts', {
      react: harness.hooks,
      '../../tsf/tsfApi': {},
      '../autoDetect': { detectUploadKind: () => 'fmc_backup' },
      '../checkpointBackupApi': {},
      '../../../platform/desktop/bridge': {},
      '../fmcBackupApi': {
        uploadFmcBackup: async () => catalog,
        deleteFmcBackup: async id => { deleted.push(id) },
        selectFmcBackupRevision: (_id, _archive, _revision, _cli, signal) =>
          new Promise(resolve => reads.push({ resolve, signal })),
      },
      '../browserArchive': { browserArchiveRuntime: browser },
      '../archiveProgress': loadCjs('../src/features/source/archiveProgress.ts', {}),
      '../sourceApi': {},
    })
    const render = () => {
      harness.resetCursor()
      return useSourceIntake({ liveDeviceAccess: false, offlineBackupEnabled: true, view: 'report', onClearExternal() {} })
    }
    const file = new File(['archive'], 'backup.tar')
    render().updateFile(file)
    await Promise.resolve()
    await Promise.resolve()
    let state = render()
    assert.equal(state.backupCatalog, catalog)
    const pending = state.selectBackup('archive', '1')
    state = render()
    assert.equal(state.loading, true)
    state.cancelArchive()
    state = render()
    assert.equal(state.tsfProgress.cancelling, true)
    assert.equal(state.backupCatalog, catalog)
    assert.equal(reads[0].signal.aborted, !browser)
    await state.selectBackup('archive', '2')
    assert.equal(reads.length, 1, 'no overlapping revision read')
    reads[0].resolve({ sections: {} })
    await pending
    state = render()
    assert.equal(state.preview, null)
    assert.equal(state.loading, false)
    assert.equal(state.file, file)
    assert.equal(state.backupCatalog, catalog)
    assert.deepEqual(deleted, [])
    const retry = state.selectBackup('archive', '2')
    reads[1].resolve({ sections: {} })
    await retry
    assert.equal(render().preview.vendor, 'cisco_ftd')
  }
})


test('FMC progress rejects invalid fractions and keeps unknown stages indeterminate', () => {
  const { normalizeFmcProgress } = loadCjs('../src/features/source/archiveProgress.ts', {})
  assert.equal(normalizeFmcProgress('uploading', 0.5).progress, 0.5)
  for (const fraction of [null, NaN, Infinity, -1, 2]) {
    assert.equal(normalizeFmcProgress('indexing', fraction).progress, null)
  }
  assert.equal(normalizeFmcProgress('future stage', 0.5).progress, null)
  assert.equal(normalizeFmcProgress('reading', null).message, 'Reading selected firewall…')
})

test('linear progress exposes a value only when measured', async () => {
  const { LinearProgress } = await vite.load('/src/components/common/LinearProgress.tsx')
  const render = value => renderToStaticMarkup(createElement(LinearProgress, { value, label: 'Opening backup…' }))
  assert.match(render(0.5), /aria-valuenow="50"/)
  assert.doesNotMatch(render(null), /aria-valuenow|<strong>/)
  assert.match(render(null), /role="progressbar"/)
})
