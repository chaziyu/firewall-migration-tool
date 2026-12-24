const BASE_SIDEBAR_WIDTH_PX = 260
const DEPTH_WIDTH_STEP_PX = 24
const MAX_SIDEBAR_WIDTH_PX = 440

export function computeTsfSidebarWidth(expandedDirs: Record<string, boolean>): number {
  let maxDepth = 0
  for (const [dirPath, isOpen] of Object.entries(expandedDirs)) {
    if (!isOpen || !dirPath) continue
    const parts = dirPath.split('/').filter(Boolean)
    if (parts.length === 0) continue
    let allAncestorsOpen = true
    for (let i = 1; i < parts.length; i += 1) {
      const parentPath = parts.slice(0, i).join('/')
      if (!expandedDirs[parentPath]) {
        allAncestorsOpen = false
        break
      }
    }
    if (allAncestorsOpen && parts.length > maxDepth) {
      maxDepth = parts.length
    }
  }
  return Math.min(MAX_SIDEBAR_WIDTH_PX, BASE_SIDEBAR_WIDTH_PX + maxDepth * DEPTH_WIDTH_STEP_PX)
}
