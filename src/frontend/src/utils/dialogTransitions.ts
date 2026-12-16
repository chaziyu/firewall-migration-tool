let topLayerExitSupported: boolean | undefined

function supportsTopLayerExitTransition(): boolean {
  if (topLayerExitSupported !== undefined) return topLayerExitSupported
  if (typeof window === 'undefined' || !document.body || !window.CSS?.supports?.('overlay', 'auto')) return false

  const probe = document.createElement('div')
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;'
  document.body.append(probe)
  const startsDisplayed = getComputedStyle(probe).display === 'block'
  probe.style.display = 'none'
  topLayerExitSupported = startsDisplayed && getComputedStyle(probe).display === 'block'
  probe.remove()
  return topLayerExitSupported
}

export async function closeDialogWithTransition(dialog: HTMLDialogElement): Promise<void> {
  if (!dialog.open) return

  if (supportsTopLayerExitTransition()) {
    dialog.close()
    return
  }

  dialog.setAttribute('data-closing', '')
  const animations = dialog.getAnimations({ subtree: true })
  if (animations.length) {
    let timeoutId = 0
    await Promise.race([
      Promise.allSettled(animations.map((animation) => animation.finished)),
      new Promise<void>((resolve) => { timeoutId = window.setTimeout(resolve, 2000) }),
    ]).finally(() => window.clearTimeout(timeoutId))
  }

  if (!dialog.isConnected || !dialog.hasAttribute('data-closing')) return
  dialog.removeAttribute('data-closing')
  if (dialog.open) dialog.close()
}
