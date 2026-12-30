import test from 'node:test'
import assert from 'node:assert/strict'
import { createHookHarness, loadCjs } from '../support/testHelpers.mjs'

const release = { mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.1', update_available: true, can_auto_install: true }
const settle = () => new Promise(resolve => setImmediate(resolve))

function setup(api) {
  const harness = createHookHarness()
  const bridge = { getDesktopApi: () => api }
  const updateApi = loadCjs('../src/platform/desktop/updater/updateApi.ts', { '../bridge': bridge })
  const { useUpdater } = loadCjs('../src/platform/desktop/updater/useUpdater.ts', {
    react: harness.hooks, '../bridge': bridge, './updateApi': updateApi,
  })
  const oldWindow = globalThis.window
  const oldFetch = globalThis.fetch
  const win = new EventTarget()
  const timers = new Map()
  let next = 0
  win.setTimeout = (fn, ms) => { timers.set(++next, { fn, ms }); return next }
  win.clearTimeout = id => timers.delete(id)
  globalThis.window = win
  const cleanups = []
  return {
    timers, win,
    render() {
      harness.resetCursor()
      const updater = useUpdater()
      cleanups.push(...harness.flushEffects())
      return updater
    },
    close() {
      cleanups.reverse().forEach(fn => fn())
      globalThis.window = oldWindow
      globalThis.fetch = oldFetch
    },
  }
}

test('native check is delayed, coalesced, and download and install require separate approval', async () => {
  const calls = []
  let resolveCheck
  const ctx = setup({
    app_version: '1.0.0',
    update_check: () => { calls.push('check'); return new Promise(resolve => { resolveCheck = resolve }) },
    update_download: async () => { calls.push('download'); return { ok: true, staged: true, attempt_id: 'a'.repeat(32) } },
    install_update: async id => { calls.push(id); return { ok: true } },
  })
  globalThis.fetch = async url => { calls.push(url); return { ok: true, json: async () => ({ success: true }) } }
  try {
    const updater = ctx.render()
    assert.equal(updater.version, release.current_version)
    assert.equal(calls.length, 0)
    assert.ok([...ctx.timers.values()].some(t => t.ms > 0))
    const pending = updater.check()
    await updater.check()
    assert.deepEqual(calls, ['check'])
    resolveCheck(release); await pending
    assert.equal(ctx.render().state.phase, 'available')
    await ctx.render().download()
    assert.equal(ctx.render().state.phase, 'ready')
    assert.deepEqual(calls, ['check', 'download'])
    await ctx.render().install()
    assert.deepEqual(calls, ['check', 'download', '/api/update/prepare-shutdown', 'a'.repeat(32)])
    assert.equal(ctx.render().state.phase, 'installing')
  } finally { ctx.close() }
})

test('failed native verification offers retry without starting installation', async () => {
  const error = 'Verification failed'
  let attempts = 0
  const ctx = setup({
    update_check: async () => release,
    update_download: async () => ++attempts === 1
      ? { ok: false, error }
      : { ok: true, staged: true, attempt_id: 'a'.repeat(32) },
  })
  let httpCalls = 0
  globalThis.fetch = async () => { httpCalls++; throw new Error('Unexpected HTTP request') }
  try {
    await ctx.render().check()
    await ctx.render().download()
    const state = ctx.render().state
    assert.equal(state.phase, 'available')
    assert.ok(state.error)
    await ctx.render().install()
    assert.equal(httpCalls, 0)
    await ctx.render().download()
    assert.equal(ctx.render().state.phase, 'ready')
    assert.equal(attempts, 2)
  } finally { ctx.close() }
})

test('startup failure is silent and manual failure is retryable', async () => {
  let attempts = 0
  const ctx = setup({ update_check: async () => {
    if (++attempts <= 2) throw new Error('Release metadata request timed out.')
    return { ...release, update_available: false }
  } })
  try {
    ctx.render()
    const timer = [...ctx.timers.values()][0]
    ctx.timers.clear(); timer.fn(); await settle()
    assert.equal(attempts, 1)
    assert.equal(ctx.render().state.phase, 'idle')
    await ctx.render().check()
    assert.equal(ctx.render().state.phase, 'error')
    assert.ok(ctx.render().state.error)
    await ctx.render().check()
    assert.equal(ctx.render().state.phase, 'up-to-date')
  } finally { ctx.close() }
})

test('failed handoff reopens admission and preserves verified attempt for retry', async () => {
  const calls = []
  const id = 'b'.repeat(32)
  const ctx = setup({
    update_check: async () => release,
    update_download: async () => ({ ok: true, staged: true, attempt_id: id }),
    install_update: async attempt => { calls.push(attempt); return { ok: false, error: 'Handoff failed' } },
  })
  globalThis.fetch = async url => { calls.push(url); return { ok: true, json: async () => ({ success: true }) } }
  try {
    await ctx.render().check()
    await ctx.render().download()
    await ctx.render().install()
    assert.deepEqual(calls, ['/api/update/prepare-shutdown', id, '/api/update/cancel-shutdown'])
    assert.equal(ctx.render().state.phase, 'ready')
    assert.equal(ctx.render().state.attemptId, id)
  } finally { ctx.close() }
})

test('download progress and cancellation use only the native bridge', async () => {
  let complete
  let cancellations = 0
  let httpCalls = 0
  const ctx = setup({
    update_check: async () => release,
    update_download: () => new Promise(resolve => { complete = resolve }),
    update_cancel: async () => { cancellations++; complete({ ok: false, error: 'Download cancelled.' }); return true },
  })
  globalThis.fetch = async () => { httpCalls++; throw new Error('Unexpected HTTP request') }
  try {
    await ctx.render().check()
    const pending = ctx.render().download()
    assert.equal(ctx.render().state.phase, 'downloading')
    ctx.win.dispatchEvent(new CustomEvent('fw-native-event', {
      detail: { name: 'update_progress', payload: { received: 25, total: 100 } },
    }))
    assert.equal(ctx.render().state.progress, 25)
    await ctx.render().cancel()
    await pending
    assert.equal(cancellations, 1)
    assert.equal(ctx.render().state.phase, 'available')
    await ctx.render().install()
    assert.equal(httpCalls, 0)
  } finally { ctx.close() }
})

test('updater is unavailable without a native desktop bridge', async () => {
  const ctx = setup(undefined)
  let httpCalls = 0
  globalThis.fetch = async () => { httpCalls++; throw new Error('Unexpected HTTP request') }
  try {
    await ctx.render().check()
    const state = ctx.render().state
    assert.equal(state.phase, 'error')
    assert.equal(ctx.render().canCancel, false)
    assert.equal(httpCalls, 0)
  } finally { ctx.close() }
})
