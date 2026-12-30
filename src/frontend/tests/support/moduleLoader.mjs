// Test-only TS/TSX compilation. Keep the production Vite pipeline independent.
import assert from 'node:assert/strict'
import { readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { transformSync } from 'esbuild'

const TESTS_BASE = new URL('../', import.meta.url)
const compiledCache = new Map()

export function transpileCjs(relPath, append = '', { jsx = 'automatic' } = {}) {
  const filename = relPath instanceof URL ? fileURLToPath(relPath)
    : path.isAbsolute(relPath) ? relPath : fileURLToPath(new URL(relPath, TESTS_BASE))
  const key = JSON.stringify([filename, append, jsx])
  if (!compiledCache.has(key)) {
    const source = readFileSync(filename, 'utf8')
    const input = append ? source + '\n' + append : source
    compiledCache.set(key, transformSync(input, {
      sourcefile: filename,
      loader: filename.endsWith('.tsx') ? 'tsx' : 'ts',
      format: 'cjs',
      target: 'es2022',
      jsx,
      jsxFactory: 'React.createElement',
      jsxFragment: 'React.Fragment',
      tsconfigRaw: { compilerOptions: { useDefineForClassFields: true } },
    }).code)
  }
  return compiledCache.get(key)
}

export function loadCjs(relPath, resolve, { append = '', jsx = 'automatic' } = {}) {
  const compiled = transpileCjs(relPath, append, { jsx })
  const mod = { exports: {} }
  const resolveImport = typeof resolve === 'function'
    ? resolve
    : (name) => {
        if (name.endsWith('/quickSearchNavigation') && !(name in resolve)) {
          return loadCjs('../src/features/report/quickSearchNavigation.ts', {})
        }
        if (name.endsWith('.css') && !(name in resolve)) {
          return new Proxy({}, { get: (_target, property) => String(property) })
        }
        assert.ok(name in resolve, 'Unexpected import in ' + relPath + ': ' + name)
        return resolve[name]
      }
  const req = (name) => {
    const value = resolveImport(name)
    // CSS module mocks are plain objects or property proxies. Expose a real
    // ESM namespace so esbuild never mistakes a proxy property for __esModule.
    if (name.endsWith('.css')) {
      const styles = value && Object.hasOwn(value, 'default') ? value.default : value
      return { __esModule: true, default: styles }
    }
    return value
  }
  new Function('require', 'exports', 'module', compiled)(req, mod.exports, mod)
  return mod.exports
}

// For tests exercising actual local dependencies instead of injecting mocks.
export function loadLocalCjs(entry) {
  const cache = new Map()
  const load = (filename) => {
    const norm = path.normalize(filename)
    if (cache.has(norm)) return cache.get(norm).exports
    const mod = { exports: {} }
    cache.set(norm, mod)
    const req = (spec) => {
      assert.ok(spec.startsWith('.'), 'Unexpected non-local import: ' + spec)
      const base = path.resolve(path.dirname(norm), spec)
      const target = [base, base + '.ts', base + '.tsx', path.join(base, 'index.ts'), path.join(base, 'index.tsx')]
        .find(p => statSync(p, { throwIfNoEntry: false })?.isFile())
      if (!target) throw new Error('Cannot resolve ' + spec + ' from ' + norm)
      return load(target)
    }
    try {
      new Function('require', 'exports', 'module', transpileCjs(norm))(req, mod.exports, mod)
      return mod.exports
    } catch (error) {
      cache.delete(norm)
      throw error
    }
  }
  return load(entry instanceof URL ? fileURLToPath(entry) : entry)
}
