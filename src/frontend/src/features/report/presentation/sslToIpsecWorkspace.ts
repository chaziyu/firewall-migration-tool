/** Group existing findings without inventing severity or discarding evidence. */
export function groupMigrationWarnings(warnings: string[]) {
  const groups = new Map<string, string[]>()
  for (const warning of warnings) {
    const group = /web.mode|bookmark|clientless|host.check/i.test(warning) ? 'Compatibility'
      : /certificate|servercert|self.signed/i.test(warning) ? 'Certificate'
      : /listener|listening interface|underlay/i.test(warning) ? 'Listener interface'
      : /polic(?:y|ies)|ingress/i.test(warning) ? 'Firewall policies'
      : /authentication|default portal/i.test(warning) ? 'Authentication and portals'
      : 'Other review items'
    const items = groups.get(group) ?? []
    if (!items.includes(warning)) items.push(warning)
    groups.set(group, items)
  }
  return [...groups].map(([title, items]) => ({ title, items }))
}

/** Section previews retain original lines. Full CLI remains the only export. */
export function migrationCliViews(cli: string) {
  const lines = cli.split('\n')
  const headings = [
    ['phase1', 'Phase 1', 'config vpn ipsec phase1-interface'],
    ['phase2', 'Phase 2', 'config vpn ipsec phase2-interface'],
    ['policies', 'Policies', 'config firewall policy'],
  ] as const
  return [{ id: 'full', label: 'Full CLI', text: cli, startLine: 1 }, ...headings.flatMap(([id, label, heading]) => {
    const start = lines.findIndex(line => line === heading)
    if (start < 0) return []
    const end = lines.findIndex((line, index) => index > start && line === 'end')
    if (end < 0) return []
    return [{ id, label, text: lines.slice(start, end + 1).join('\n'), startLine: start + 1 }]
  })]
}
