// Chat transport is shared by the lazy assistant and explicit workspace resets.
function requestChat(path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers)
  try {
    const hostToken = sessionStorage.getItem('fw-lan-ctc-host')
    if (hostToken && /^[A-Za-z0-9_-]{43}$/.test(hostToken)) headers.set('X-FWMigrate-LAN-CTC-Host', hostToken)
    const lanToken = sessionStorage.getItem('fw-lan-ctc')
    if (lanToken && /^[A-Za-z0-9_-]{43}$/.test(lanToken)) headers.set('X-FWMigrate-LAN-CTC', lanToken)
    const token = sessionStorage.getItem('fw-local-ai')
    if (token && /^[A-Za-z0-9_-]{43}$/.test(token)) headers.set('X-FWMigrate-Local-AI', token)
  } catch {
    // Desktop uses its existing native authentication instead.
  }
  return fetch(path, { ...init, headers })
}

let pendingReset: Promise<void> = Promise.resolve()

export function resetWorkspaceChat(): Promise<void> {
  // Do not clear on widget unmount or browser refresh. Serialize explicit resets
  // with the next chat request, preserving provider credentials.
  pendingReset = pendingReset.then(async () => {
    await requestChat('/api/chat?workspace_reset=1', { method: 'DELETE', keepalive: true })
  }).catch(() => {
    // Offline/unauthorized workspace resets must not block configuration analysis.
    // Source-scoped restoration and inference still reject unrelated history.
  })
  return pendingReset
}

export async function chatFetch(path: string, init: RequestInit = {}) {
  await pendingReset
  return requestChat(path, init)
}

export function chatStatePath(vendor: string, filename: string, digest?: string, evidenceId?: string | null) {
  const params = new URLSearchParams({ scope: 'source', vendor, filename })
  if (digest) params.set('source_digest', digest)
  if (evidenceId) params.set('evidence_id', evidenceId)
  return '/api/chat?' + params.toString()
}

export function workspaceChatStatePath(mode: string, revision: string) {
  return '/api/chat?' + new URLSearchParams({ scope: 'workspace', workspace_mode: mode, context_revision: revision }).toString()
}
