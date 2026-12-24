import test from 'node:test'
import assert from 'node:assert/strict'
import { canFitViewport } from '../../src/components/layout/workspaceViewport.ts'

test('viewport fit uses measured result and workspace bounds', () => {
  assert.equal(canFitViewport(500, 70, 768, 768), true)
  assert.equal(canFitViewport(70, 70, 768, 769), true)
  assert.equal(canFitViewport(69, 70, 390, 390), false)
  assert.equal(canFitViewport(500, 70, 768, 770), false)
  assert.equal(canFitViewport(0, 70, 220, 220), false)
})
