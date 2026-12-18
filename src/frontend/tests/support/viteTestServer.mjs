import { createServer } from 'vite'

export function createSharedVite() {
  let server
  return {
    async beforeHook() {
      server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' })
    },
    async afterHook() { await server?.close(); server = undefined },
    load(id) { return server.ssrLoadModule(id) },
  }
}
