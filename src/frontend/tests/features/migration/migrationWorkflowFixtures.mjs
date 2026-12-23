import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

export const ROOT = path.resolve(new URL('../../..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))

export function loadModuleGraph(entryRelPath, fetchImpl = async () => ({})) {
  const cache = new Map()
  const loadModule = (absPath) => {
    const normalized = path.normalize(absPath)
    if (cache.has(normalized)) return cache.get(normalized).exports
    const source = readFileSync(normalized, 'utf8')
    const compiled = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    }).outputText
    const mod = { exports: {} }
    cache.set(normalized, mod)
    const req = (spec) => {
      if (spec.endsWith('api/client') || spec.endsWith('/client')) {
        return {
          postJson: (url, body) => fetchImpl('POST_JSON', url, body),
          postBlob: (url, body) => fetchImpl('POST_BLOB', url, body),
          postMigrationJson: (url, source, payload = {}, opts = {}) =>
            fetchImpl('POST_JSON', url, {
              source,
              ...payload,
              ...(opts?.targetSource ? { target_source: opts.targetSource } : {}),
            }),
          postMigrationBlob: (url, source, payload = {}) =>
            fetchImpl('POST_BLOB', url, { source, ...payload }),
        }
      }
      const resolvedBase = path.resolve(path.dirname(normalized), spec)
      const candidates = [resolvedBase, `${resolvedBase}.ts`, `${resolvedBase}.tsx`]
      const target = candidates.find((c) => {
        try { readFileSync(c, 'utf8'); return true } catch { return false }
      })
      if (!target) throw new Error(`Cannot resolve ${spec} from ${normalized}`)
      return loadModule(target)
    }
    new Function('require', 'exports', 'module', compiled)(req, mod.exports, mod)
    return mod.exports
  }
  return loadModule(path.join(ROOT, entryRelPath))
}

export function mockBackendRecommendations(pairId, fields) {
  const used = new Set()
  return fields.map((f, idx) => {
    if (f.value && String(f.value).trim()) return f
    if (f.choices?.length) return { ...f, value: f.choices[0], autoFilled: true }
    const role = f.fieldRole
    const src = f.sourceName || f.label.split('(')[0].trim()
    let value = ''
    if (role === 'unit') value = '0'
    else if (role === 'security_level') value = /wan|outside/i.test(src) ? '0' : /lan|inside/i.test(src) ? '100' : '50'
    else if (role === 'nameif') value = src.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || `if_${idx + 1}`
    else if (role === 'target_zone') value = src.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || `zone_${idx + 1}`
    else if (role === 'target_interface') {
      const m = src.match(/(\d+)$/)
      let n = m ? Number(m[1]) : idx + 1
      const fmt = (k) => pairId.endsWith('palo_alto') ? `ethernet1/${Math.max(1, k)}`
        : pairId.endsWith('fortigate') ? `port${Math.max(1, k)}`
          : pairId.endsWith('juniper_srx') ? `ge-0/0/${Math.max(0, k - 1)}`
            : `GigabitEthernet0/${Math.max(0, k - 1)}`
      let cand = fmt(n)
      while (used.has(cand)) { n += 1; cand = fmt(n) }
      used.add(cand)
      value = cand
    } else if (f.key === 'vdom') value = 'root'
    else if (f.key.includes('vsys')) value = 'vsys1'
    else if (f.key.includes('virtual_router')) value = 'default'
    return value ? { ...f, value, autoFilled: true } : f
  })
}

export function loadAdapter(fetchImpl) {
  const wrappedFetch = async (method, url, body) => {
    try {
      return await fetchImpl(method, url, body)
    } catch (err) {
      if (url === '/api/migration/recommendations' && err instanceof Error && err.message.startsWith('Unexpected ')) {
        return { success: true, fields: mockBackendRecommendations(body.pair_id, body.fields) }
      }
      throw err
    }
  }
  return loadModuleGraph('src/features/migration/unifiedMigrationAdapter.ts', wrappedFetch)
}

