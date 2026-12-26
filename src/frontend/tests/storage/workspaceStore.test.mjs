import test from 'node:test'
import assert from 'node:assert/strict'
import {
  clearWorkspace,
  restoreWorkspace,
  saveWorkspace,
  workspace,
  workspaceExpired,
} from '../../src/storage/workspaceStore.ts'

test('conversion session state is memory-only and clears when source context changes', async () => {
  await clearWorkspace()
  await saveWorkspace({
    preview: { source_evidence: { vendor: 'palo_alto', source_name: 'a.xml', source_text: '<config />' } },
  })
  await saveWorkspace({
    conversionId: 'conv-1',
    conversionResult: { conversion_id: 'conv-1', revision: 1 },
  })
  assert.equal(workspace().conversionId, 'conv-1')
  assert.deepEqual(workspace().conversionResult, { conversion_id: 'conv-1', revision: 1 })

  await saveWorkspace({
    preview: { source_evidence: { vendor: 'palo_alto', source_name: 'b.xml', source_text: '<config version="11.1" />' } },
  })
  assert.equal(workspace().conversionId, undefined)
  assert.equal(workspace().conversionResult, null)
  await clearWorkspace()
})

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
  assert.equal(workspace().conversionResult, null)
})

test('changing target source or target device invalidates active conversion result', async () => {
  await clearWorkspace()
  await saveWorkspace({ preview: { vendor: 'fortigate', source_digest: 'sha-1' } })
  await saveWorkspace({ conversionId: 'conv-2', conversionResult: { conversion_id: 'conv-2', revision: 3 } })

  await saveWorkspace({ targetDevice: 'different-target' })
  assert.equal(workspace().conversionId, undefined)
  assert.equal(workspace().conversionResult, null)

  await saveWorkspace({ conversionId: 'conv-3', conversionResult: { conversion_id: 'conv-3', revision: 1 } })
  await saveWorkspace({ targetSource: { source_name: 'target.xml', source_text: '<config />' } })
  assert.equal(workspace().conversionId, undefined)
  assert.equal(workspace().conversionResult, null)
  await clearWorkspace()
})
