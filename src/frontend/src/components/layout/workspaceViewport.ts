/**
 * A visible primary viewport opts into fit mode. The shell allocates its
 * remaining block size; if measured controls leave no usable result area,
 * return to natural flow. Never subtract a guessed header height.
 */
const VIEWPORT = '[data-workspace-viewport]:not([hidden] *, [hidden], dialog *)'

export function canFitViewport(clientHeight: number, minimum: number, workspaceHeight: number, workspaceScrollHeight: number) {
  return clientHeight >= minimum && workspaceScrollHeight <= workspaceHeight + 1
}

function controlsFor(main: HTMLElement, viewport: HTMLElement): HTMLElement[] {
  const controls: HTMLElement[] = []
  for (let node: HTMLElement | null = viewport; node && node !== main; node = node.parentElement) {
    const parent: HTMLElement | null = node.parentElement
    if (!parent) break
    for (const sibling of parent.children) {
      if (sibling !== node && sibling instanceof HTMLElement && !sibling.hidden && sibling.tagName !== 'DIALOG' && sibling.getClientRects().length) controls.push(sibling)
    }
  }
  if (viewport.dataset.workspaceViewport === 'split') {
    for (const pane of viewport.querySelectorAll<HTMLElement>('.tsf-viewer-pane, .tsf-tree-pane')) {
      for (const child of pane.children) {
        if (child instanceof HTMLElement && !child.matches('.tsf-code-wrap, .tsf-result-list, .tsf-tree-scroll') && child.getClientRects().length) controls.push(child)
      }
    }
  }
  return controls
}

function minimumViewport(viewport: HTMLElement) {
  const header = viewport.querySelector<HTMLElement>('thead')
  const row = viewport.querySelector<HTMLElement>('tbody tr:not(.report-virtual-spacer)')
  if (header && row) return header.offsetHeight + row.offsetHeight
  const line = parseFloat(getComputedStyle(viewport).lineHeight) || parseFloat(getComputedStyle(viewport).fontSize) || 16
  return Math.ceil(line * 3)
}

export function observeWorkspaceViewport(main: HTMLElement): () => void {
  let viewport: HTMLElement | null = null
  let path: HTMLElement[] = []
  let controls: HTMLElement[] = []
  let frame = 0
  let lastSignature = ''
  let disposed = false
  const signature = (items: HTMLElement[]) => [window.innerWidth, window.innerHeight,
    window.visualViewport?.height ?? 0, main.clientWidth,
    ...items.map(item => Math.round(item.getBoundingClientRect().height * 10) / 10)].join(':')
  const resize = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => {
    if (signature(controls) !== lastSignature) schedule()
  })

  function clearPath() {
    for (const node of path) delete node.dataset.workspacePath
    path = []
    if (viewport) delete viewport.dataset.workspaceActiveViewport
  }
  function apply() {
    frame = 0
    if (disposed) return
    const candidates = Array.from(main.querySelectorAll<HTMLElement>(VIEWPORT)).filter(node => node.getClientRects().length > 0)
    clearPath()
    viewport = candidates.length === 1 ? candidates[0] : null
    resize?.disconnect()
    if (!viewport) {
      main.dataset.workspaceLayout = 'flow'
      controls = []
      lastSignature = signature(controls)
      return
    }
    for (let node = viewport.parentElement; node && node !== main; node = node.parentElement) {
      node.dataset.workspacePath = 'true'
      path.push(node)
    }
    viewport.dataset.workspaceActiveViewport = viewport.dataset.workspaceViewport
    main.dataset.workspaceLayout = 'fit'
    const stackedSplit = viewport.classList.contains('tsf-split') &&
      getComputedStyle(viewport).gridTemplateColumns.trim().split(/\s+/).length < 2
    const splitTooShort = viewport.dataset.workspaceViewport === 'split' && Array.from(viewport.querySelectorAll<HTMLElement>('.tsf-viewer-pane, .tsf-tree-pane')).some(pane => {
      const result = pane.querySelector<HTMLElement>('.tsf-code-wrap, .tsf-result-list, .tsf-tree-scroll')
      return pane.scrollHeight > pane.clientHeight + 1 || Boolean(result && result.clientHeight < minimumViewport(result))
    })
    if (stackedSplit || splitTooShort || !canFitViewport(viewport.clientHeight, minimumViewport(viewport), main.clientHeight, main.scrollHeight)) {
      main.dataset.workspaceLayout = 'flow'
    }
    controls = controlsFor(main, viewport)
    lastSignature = signature(controls)
    for (const control of controls) resize?.observe(control)
    resize?.observe(main)
  }
  function schedule() {
    if (!frame && !disposed) frame = requestAnimationFrame(apply)
  }
  const mutations = new MutationObserver(records => {
    // Virtual row mutations must not trigger another shell calculation.
    const active = viewport
    if (records.some(record => !active || record.target === active || !active.contains(record.target) || (active.dataset.workspaceViewport === 'split' && !(record.target instanceof Element && record.target.closest('.tsf-code-wrap, .tsf-result-list, .tsf-tree-scroll'))))) schedule()
  })
  mutations.observe(main, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'data-workspace-viewport'] })
  const rootMutation = new MutationObserver(schedule)
  rootMutation.observe(document.documentElement, { attributes: true, attributeFilter: ['style', 'class'] })
  window.addEventListener('resize', schedule)
  window.visualViewport?.addEventListener('resize', schedule)
  apply()
  return () => {
    disposed = true
    if (frame) cancelAnimationFrame(frame)
    resize?.disconnect()
    mutations.disconnect()
    rootMutation.disconnect()
    window.removeEventListener('resize', schedule)
    window.visualViewport?.removeEventListener('resize', schedule)
    clearPath()
    delete main.dataset.workspaceLayout
  }
}
