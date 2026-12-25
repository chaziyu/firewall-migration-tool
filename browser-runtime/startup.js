/* Static web entry-point recovery, before React and Python start. */
(() => {
  'use strict';
  const marker = '__fmt_retry';
  let retrying = false;
  let mounted = false;
  let timeout;
  const fallback = () => document.getElementById('fmt-startup');
  function showFailure() {
    const node = fallback();
    if (node) {
      node.setAttribute('role', 'alert');
      node.querySelector('p').textContent = 'The application could not start. Reload the page to retry.';
    }
  }
  function recover() {
    if (mounted || retrying) return;
    const url = new URL(location.href);
    if (url.searchParams.has(marker)) {
      showFailure();
      return;
    }
    retrying = true;
    url.searchParams.set(marker, '1');
    location.replace(url.href);
  }
  function onAssetError(event) {
    const target = event.target;
    if ((target instanceof HTMLScriptElement && target.type === 'module') ||
        (target instanceof HTMLLinkElement && target.rel === 'modulepreload')) recover();
  }
  function onPreloadError(event) {
    if (mounted) return; // Never reload an active workspace or discard customer data.
    event.preventDefault();
    recover();
  }
  addEventListener('error', onAssetError, true);
  addEventListener('vite:preloadError', onPreloadError);
  document.addEventListener('DOMContentLoaded', () => {
    const root = document.getElementById('root');
    if (!root) return;
    const observer = new MutationObserver(checkMounted);
    function checkMounted() {
      if (fallback() || !root.childElementCount) return;
      mounted = true;
      observer.disconnect();
      clearTimeout(timeout);
      removeEventListener('error', onAssetError, true);
      removeEventListener('vite:preloadError', onPreloadError);
      const url = new URL(location.href);
      if (url.searchParams.has(marker)) {
        url.searchParams.delete(marker);
        history.replaceState(history.state, '', url.href);
      }
    }
    observer.observe(root, {childList: true});
    checkMounted();
    if (!mounted) timeout = setTimeout(showFailure, 30000);
  }, {once: true});
})();
