// Hiding a parent iframe with display:none does not change visibilityState.
// The extension signals that separately from the browser's tab lifecycle.
let embedVisible = true

export function isPageVisible() {
  return embedVisible && document.visibilityState !== 'hidden'
}

export function setEmbedVisible(value) {
  if (typeof value !== 'boolean' || embedVisible === value) return
  const previous = isPageVisible()
  embedVisible = value
  if (previous !== isPageVisible()) document.dispatchEvent(new Event('embedvisibilitychange'))
}
