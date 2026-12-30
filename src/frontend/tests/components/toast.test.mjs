import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs } from '../support/testHelpers.mjs'

function loadToast(hooks) {
  const styles = new Proxy({}, { get: (_target, prop) => String(prop) })
  return loadCjs('../src/components/common/Toast.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    './Toast.module.css': styles,
  }).Toast
}

function renderToast(harness, Toast, props) {
  harness.resetCursor()
  const tree = Toast(props)
  harness.flushEffects()
  return tree
}

function createFakeTimers() {
  let nextId = 1
  const timers = new Map()
  return {
    timers,
    window: {
      setTimeout(fn, delay) {
        const id = nextId++
        timers.set(id, { fn, delay })
        return id
      },
      clearTimeout(id) {
        timers.delete(id)
      },
    },
    fireAll() {
      const entries = [...timers.values()]
      timers.clear()
      for (const entry of entries) entry.fn()
    },
  }
}

test('Toast dismisses immediately on manual click and cancels its auto-dismiss timer', () => {
  const originalWindow = globalThis.window
  const fake = createFakeTimers()
  globalThis.window = fake.window
  try {
    const harness = createHookHarness()
    const Toast = loadToast(harness.hooks)
    let dismissed = 0
    const tree = renderToast(harness, Toast, { message: 'Saved', onDismiss: () => dismissed++, durationMs: 5000 })
    assert.equal(tree.props.role, 'status')
    assert.equal(tree.props['aria-live'], 'polite')
    assert.equal(fake.timers.size, 1)

    const closeBtn = tree.props.children.find(child => child?.type === 'button')
    closeBtn.props.onClick()
    assert.equal(dismissed, 1)
    assert.equal(fake.timers.size, 0)

    // Repeated clicks for the same active message do not double-dismiss
    closeBtn.props.onClick()
    assert.equal(dismissed, 1)
  } finally {
    globalThis.window = originalWindow
  }
})

test('Toast auto-dismisses once using the latest onDismiss callback', () => {
  const originalWindow = globalThis.window
  const fake = createFakeTimers()
  globalThis.window = fake.window
  try {
    const harness = createHookHarness()
    const Toast = loadToast(harness.hooks)
    const calls = []
    renderToast(harness, Toast, { message: 'Export ready', onDismiss: () => calls.push('first'), durationMs: 2500 })
    renderToast(harness, Toast, { message: 'Export ready', onDismiss: () => calls.push('latest'), durationMs: 2500 })
    assert.equal(fake.timers.size, 1)
    fake.fireAll()
    assert.deepEqual(calls, ['latest'])
  } finally {
    globalThis.window = originalWindow
  }
})

test('Toast does not schedule a timer when durationMs is nonpositive or message is empty', () => {
  const originalWindow = globalThis.window
  const fake = createFakeTimers()
  globalThis.window = fake.window
  try {
    const harness = createHookHarness()
    const Toast = loadToast(harness.hooks)
    assert.equal(renderToast(harness, Toast, { message: '', onDismiss: () => {} }), null)
    assert.equal(fake.timers.size, 0)
    renderToast(harness, Toast, { message: 'Sticky', onDismiss: () => {}, durationMs: 0 })
    assert.equal(fake.timers.size, 0)
  } finally {
    globalThis.window = originalWindow
  }
})
