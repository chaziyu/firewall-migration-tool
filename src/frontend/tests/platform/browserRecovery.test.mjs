import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

const bootstrap = readFileSync(new URL('../../../../browser-runtime/bootstrap.js', import.meta.url), 'utf8')
const project = 'https://example.test/fmt/'

function harness() {
  let now = 0
  let sequence = 0
  const timers = new Map()
  const listeners = new EventTarget()
  const document = new EventTarget()
  document.currentScript = { src: project + 'engine/build/bootstrap.js' }
  document.hidden = false
  const storage = new Map()
  const workers = []
  const network = []
  class Worker extends EventTarget {
    constructor(url) { super(); this.url = url; this.messages = []; this.terminated = false; workers.push(this) }
    postMessage(message) { this.messages.push(message) }
    terminate() { this.terminated = true }
    receive(data) { this.dispatchEvent(new MessageEvent('message', { data })) }
  }
  class LocalRequest extends Request {
    constructor(input, init) { super(typeof input === 'string' ? new URL(input, project) : input, init) }
  }
  const sandbox = {
    Worker, document, navigator: {}, location: { href: project, origin: new URL(project).origin },
    performance: { now: () => now, getEntriesByType: () => [] },
    Date: class extends Date { static now() { return now } },
    sessionStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) },
    setTimeout: (fn, delay) => { const id = ++sequence; timers.set(id, { fn, at: now + delay }); return id },
    clearTimeout: id => timers.delete(id),
    addEventListener: listeners.addEventListener.bind(listeners),
    dispatchEvent: listeners.dispatchEvent.bind(listeners),
    fetch: async input => { network.push(input); return new Response('{}') },
    URL, Request: LocalRequest, Response, DOMException, Event, CustomEvent, File, FormData, Blob, ArrayBuffer, console,
  }
  runInNewContext(bootstrap, sandbox, { filename: 'bootstrap.js' })
  function advance(ms) {
    const end = now + ms
    for (;;) {
      const next = [...timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0]
      if (!next) break
      now = next[1].at
      timers.delete(next[0])
      next[1].fn()
    }
    now = end
  }
  function hide(hidden) { document.hidden = hidden; document.dispatchEvent(new Event('visibilitychange')) }
  return { sandbox, workers, network, advance, hide, storage, status: () => sandbox.fwmigrateBrowserRuntimeStatus() }
}

test('foreground health probe is bounded and advisory; a late response restores readiness', () => {
  const { sandbox, workers, advance, hide, network, status } = harness()
  const worker = workers[0]
  worker.receive({ type: 'ready' })
  assert.equal(status(), 'ready')
  hide(true)
  advance(120_000)
  assert.equal(worker.messages.length, 0, 'No background heartbeat')
  hide(false)
  const ping = worker.messages.at(-1)
  assert.equal(ping.type, 'ping')
  advance(30_000)
  assert.equal(status(), 'unresponsive')
  assert.equal(worker.terminated, false, 'An idle probe cannot destroy the workspace engine')
  worker.receive({ type: 'pong', id: ping.id })
  assert.equal(status(), 'ready')
  assert.equal(network.length, 0)
  assert.equal(sandbox.location.href, project)
})

test('worker failure and explicit restart do not reload or forward local API traffic', async () => {
  const { sandbox, workers, status, network } = harness()
  const worker = workers[0]
  worker.receive({ type: 'ready' })
  const request = sandbox.fetch('/api/capabilities')
  const rejected = assert.rejects(request, /Restart the local engine/)
  for (let i = 0; !worker.messages.length && i < 100; i++) await new Promise(resolve => setImmediate(resolve))
  assert.equal(worker.messages.length, 1)
  worker.dispatchEvent(new Event('error'))
  await rejected
  assert.equal(status(), 'failed')
  assert.equal(worker.terminated, true)
  assert.equal(sandbox.fwmigrateResetBrowserWorker(), true)
  assert.equal(status(), 'starting')
  workers[1].receive({ type: 'ready' })
  assert.equal(status(), 'ready')
  assert.equal(sandbox.location.href, project)
  assert.equal(network.length, 0)
})

test('hidden time does not count against a running request deadline', async () => {
  const { sandbox, workers, advance, hide, status } = harness()
  const worker = workers[0]
  worker.receive({ type: 'ready' })
  const request = sandbox.fetch('/api/capabilities')
  const rejected = assert.rejects(request, /Restart the local engine/)
  // Request.arrayBuffer uses async web APIs; wait for posting before advancing.
  for (let i = 0; !worker.messages.length && i < 100; i++) await new Promise(resolve => setImmediate(resolve))
  assert.equal(worker.messages.length, 1)
  advance(60_000)
  hide(true)
  advance(30 * 60_000)
  assert.equal(status(), 'ready')
  hide(false)
  advance(9 * 60_000 - 1)
  assert.equal(status(), 'ready')
  advance(1)
  await rejected
  assert.equal(status(), 'timeout')
  assert.equal(worker.terminated, true)
})
