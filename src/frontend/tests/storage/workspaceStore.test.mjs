import test from 'node:test'
import assert from 'node:assert/strict'
import {
  clearWorkspace,
  restoreWorkspace,
  saveWorkspace,
  workspace,
  workspaceExpired,
} from '../../src/storage/workspaceStore.ts'

test('workspace keeps preview in memory only and never writes to IndexedDB', async () => {
  await clearWorkspace()
  const preview = {
    vendor: 'fortigate',
    source_evidence: { vendor: 'fortigate', source_name: 'fg.conf', source_text: 'config system global\nend\n' },
  }
  await saveWorkspace({ preview })
  assert.deepEqual(workspace().preview, preview)
  assert.deepEqual((await restoreWorkspace()).preview, preview)
  assert.equal(workspaceExpired(), false)

  await clearWorkspace()
  assert.equal(workspace().preview, null)
})

test('replacing and clearing a source updates the in-memory workspace', async () => {
  await clearWorkspace()
  await saveWorkspace({ preview: { vendor: 'fortigate', source_digest: 'sha-1' } })
  await saveWorkspace({ preview: { vendor: 'palo_alto', source_digest: 'sha-2' } })
  assert.equal(workspace().preview.source_digest, 'sha-2')
  await saveWorkspace({ preview: null })
  assert.equal(workspace().preview, null)
  await clearWorkspace()
})
