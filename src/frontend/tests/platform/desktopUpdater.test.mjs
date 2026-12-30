import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../support/testHelpers.mjs'

const release = { mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.1', update_available: true, can_auto_install: true }
const settle = () => new Promise(resolve => setImmediate(resolve))

function setup(api) {
  const harness = createHookHarness()
  const { useUpdater } = loadCjs('../src/platform/desktop/updater/useUpdater.ts', {
    react: harness.hooks, '../bridge': { getDesktopApi: () => api },
  })
  const { UpdateChecker } = loadCjs('../src/platform/desktop/updater/UpdateChecker.tsx', {
    'react/jsx-runtime': jsxRuntime, './useUpdater': { useUpdater },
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
    render() { harness.resetCursor(); const tree = nodes(UpdateChecker({})); cleanups.push(...harness.flushEffects()); return tree },
    close() { cleanups.reverse().forEach(fn => fn()); globalThis.window = oldWindow; globalThis.fetch = oldFetch },
  }
}
const button = (tree, label) => tree.find(node => node.type === 'button' && node.props.children === label)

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
    const tree = ctx.render()
    assert.ok(tree.some(n => n.props?.children === 'v1.0.0'))
    assert.deepEqual([...ctx.timers.values()].map(t => t.ms), [4000])
    const check = button(tree, 'Check update').props.onClick
    check(); check()
    assert.deepEqual(calls, ['check'])
    assert.equal(ctx.timers.size, 0)
    resolveCheck(release); await settle()
    button(ctx.render(), 'Download Update').props.onClick(); await settle()
    assert.deepEqual(calls, ['check', 'download'])
    button(ctx.render(), 'Install Update').props.onClick(); await settle()
    assert.deepEqual(calls, ['check', 'download', '/api/update/prepare-shutdown', 'a'.repeat(32)])
    assert.ok(button(ctx.render(), 'Installing...'))
  } finally { ctx.close() }
})

test('failed native verification offers retry without starting installation', async () => {
  const error = 'The release manifest signature is invalid or untrusted.'
  const ctx = setup({ update_check: async () => release, update_download: async () => ({ ok: false, error }) })
  globalThis.fetch = async () => { throw new Error('Unexpected HTTP request') }
  try {
    button(ctx.render(), 'Check update').props.onClick(); await settle()
    button(ctx.render(), 'Download Update').props.onClick(); await settle()
    const tree = ctx.render()
    assert.ok(button(tree, 'Retry Update'))
    assert.equal(tree.filter(n => n.props?.className === 'fw-update-error' && n.props.children === error).length, 1)
    assert.ok(!button(tree, 'Install Update'))
  } finally { ctx.close() }
})

test('startup failure is silent and manual failure is retryable', async () => {
  const ctx = setup({ update_check: async () => { throw new Error('Release metadata request timed out.') } })
  try {
    ctx.render()
    const timer = [...ctx.timers.values()][0]; ctx.timers.clear(); timer.fn(); await settle()
    assert.ok(!ctx.render().some(n => n.props?.className === 'fw-update-error'))
    button(ctx.render(), 'Check update').props.onClick(); await settle()
    assert.ok(ctx.render().some(n => n.props?.children === 'Unable to reach update server. Try again.'))
  } finally { ctx.close() }
})

test('failed handoff reopens admission and preserves verified attempt for retry', async () => {
  const calls = []
  const ctx = setup({ update_check: async () => release, update_download: async () => ({ ok: true, staged: true, attempt_id: 'b'.repeat(32) }), install_update: async () => ({ ok: false, error: 'Handoff failed' }) })
  globalThis.fetch = async url => { calls.push(url); return { ok: true, json: async () => ({ success: true }) } }
  try {
    button(ctx.render(), 'Check update').props.onClick(); await settle()
    button(ctx.render(), 'Download Update').props.onClick(); await settle()
    button(ctx.render(), 'Install Update').props.onClick(); await settle()
    assert.deepEqual(calls, ['/api/update/prepare-shutdown', '/api/update/cancel-shutdown'])
    assert.ok(button(ctx.render(), 'Install Update'))
  } finally { ctx.close() }
})

test('download progress and cancellation use only the native bridge', async () => {
  let complete
  let cancellations = 0
  const ctx = setup({
    update_check: async () => release,
    update_download: () => new Promise(resolve => { complete = resolve }),
    update_cancel: async () => { cancellations += 1; complete({ ok: false, error: 'Download cancelled.' }); return true },
  })
  globalThis.fetch = async () => { throw new Error('Unexpected HTTP request') }
  try {
    button(ctx.render(), 'Check update').props.onClick(); await settle()
    button(ctx.render(), 'Download Update').props.onClick(); await settle()
    ctx.win.dispatchEvent(new CustomEvent('fw-native-event', {
      detail: { name: 'update_progress', payload: { received: 25, total: 100 } },
    }))
    assert.ok(ctx.render().some(n => n.props?.children === '25% downloaded'))
    button(ctx.render(), 'Cancel Download').props.onClick(); await settle()
    assert.equal(cancellations, 1)
    assert.ok(button(ctx.render(), 'Retry Update'))
    assert.ok(!button(ctx.render(), 'Install Update'))
  } finally { ctx.close() }
})
