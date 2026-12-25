/** Decorative symbols for configuration-derived packet paths. */
export function NetworkSymbol({ kind }: { kind: string }) {
  const type = kind.toLowerCase()
  return <svg aria-hidden="true" focusable="false" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    {type === 'firewall' ? <><rect x="2.5" y="4" width="19" height="16" rx="1" /><path d="M3 9h18M3 15h18M8 4v5m8-5v5m-4 0v6M8 15v5m8-5v5" /></>
      : type === 'endpoint' ? <><rect x="3" y="3.5" width="18" height="13" rx="2" /><path d="M12 16.5v4m-5 0h10" /></>
      : type === 'physical' ? <><rect x="3" y="5" width="18" height="14" rx="2" /><path d="M7 9h10v5h-3v3h-4v-3H7zM9 9v3m3-3v3m3-3v3" /></>
      : type === 'link' ? <><path d="M10 7l2-2a4 4 0 0 1 6 6l-2 2m-2 4-2 2a4 4 0 0 1-6-6l2-2m1 4 6-6" /></>
      : <><circle cx="12" cy="12" r="8" /><path d="M8 12h8" /></>}
  </svg>
}
