import { useEffect, useState } from 'react'
import { PropertyTable } from '../../components/common/PropertyTable'
import type { LifecycleCardData } from '../source/types'
import { fetchLifecycleStatus } from '../source/sourceApi'
import './Overview.css'

function isMutedLifecycleValue(value: string): boolean {
  return /^(unknown(\s+model)?|—|n\/a)$/i.test(value.trim())
}

function fallbackSubtitle(card: LifecycleCardData): string {
  const prefix = card.vendor === 'palo_alto'
    ? 'PAN-OS branch support & patch status'
    : card.vendor === 'cisco_asa'
      ? 'ASA branch support & release status'
      : 'Model & FortiOS branch support status'
  return `${prefix} · Source: ${card.source_label || 'Offline snapshot'}`
}

function overviewLifecycleRows(card: LifecycleCardData): Array<{ label: string; value: string }> {
  const labels = card.vendor === 'palo_alto'
    ? {
        current: 'Current PAN-OS',
        latest: 'Latest Patch in Branch',
        supportEnd: 'Branch End of Life (EOL)',
        hardwareEnd: 'Hardware End-of-Life',
      }
    : card.vendor === 'cisco_asa'
      ? {
          current: 'Current ASA Software',
          latest: 'Latest Release in Branch',
          supportEnd: 'Branch End of Life (EOL)',
          hardwareEnd: null,
        }
      : {
          current: 'Current Firmware',
          latest: 'Latest Firmware in Branch',
          supportEnd: 'Branch End of Support (EOS)',
        hardwareEnd: 'Hardware End of Support (EOS)',
        }
  const byLabel = new Map(card.rows.map((row) => [row.label, row.value]))
  const latest = byLabel.get(labels.latest) ?? 'Unknown'
  const supportEnd = byLabel.get(labels.supportEnd) ?? 'Unknown'
  const hardwareEnd = labels.hardwareEnd ? byLabel.get(labels.hardwareEnd) : undefined

  return [
    { label: 'Current Version', value: byLabel.get(labels.current) ?? 'Unknown' },
    { label: 'Latest in Branch', value: latest },
    { label: 'Branch EOS', value: supportEnd },
    { label: 'Hardware EOS', value: hardwareEnd ?? 'Unverified' },
  ]
}

export function LifecycleCard({
  lifecycle,
  onLifecycleResolved,
  overview = false,
}: {
  lifecycle: LifecycleCardData
  onLifecycleResolved?: (card: LifecycleCardData) => void
  overview?: boolean
}) {
  const [resolved, setResolved] = useState<{
    forLifecycle: LifecycleCardData
    card: LifecycleCardData
  } | null>(null)

  const card = resolved?.forLifecycle === lifecycle ? resolved.card : lifecycle
  const rows: Array<{ label: string; value: string; detail?: string }> = overview ? overviewLifecycleRows(card) : card.rows

  useEffect(() => {
    if (!lifecycle.needs_live_refresh || !lifecycle.refresh_params) return

    const controller = new AbortController()
    let active = true

    fetchLifecycleStatus(lifecycle.refresh_params, controller.signal)
      .then((fresh) => {
        if (!active) return
        setResolved({ forLifecycle: lifecycle, card: fresh })
        onLifecycleResolved?.(fresh)
      })
      .catch((error: unknown) => {
        if (!active || controller.signal.aborted) return
        if (error instanceof DOMException && error.name === 'AbortError') return
        const fallback = {
          ...lifecycle,
          needs_live_refresh: false,
          subtitle: fallbackSubtitle(lifecycle),
        }
        setResolved({
          forLifecycle: lifecycle,
          card: fallback,
        })
        onLifecycleResolved?.(fallback)
      })

    return () => {
      active = false
      controller.abort()
    }
  }, [lifecycle, onLifecycleResolved])

  return (
    <section className="lifecycle-section" aria-labelledby={`${card.id}-title`}>
      <div id={card.id} className="lifecycle-card">
        <div className="lifecycle-card-header">
          <div className="lifecycle-card-heading">
            <h3 id={`${card.id}-title`} className="fw-overview-panel-title">
              {card.title}
            </h3>
          </div>
          <span id={card.badge.id} className={`lifecycle-status inventory-tone-${card.badge.variant === 'warn' || card.badge.variant === 'deny' ? card.badge.variant : card.badge.variant === 'allow' ? 'neutral' : 'muted'}`}>
            {card.badge.text}
          </span>
        </div>
        {overview ? <PropertyTable columns="single" className="fw-overview-properties" items={rows.map(row => ({
          label: row.label,
          value: <><span className={isMutedLifecycleValue(row.value) ? 'fw-overview-missing' : undefined}>{row.value}</span>
            {row.detail && <span className="lifecycle-row-detail">{row.detail}</span>}</>,
        }))} /> : <dl className="lifecycle-rows">
          {rows.map((row) => (
            <div key={row.label} className="lifecycle-row">
              <dt>{row.label}</dt>
              <dd className={isMutedLifecycleValue(row.value) ? 'is-muted' : undefined}>
                {row.value}
                {row.detail && <span className="lifecycle-row-detail">{row.detail}</span>}
              </dd>
            </div>
          ))}
        </dl>}
        {!overview && card.subtitle && <p className="lifecycle-subtitle">{card.subtitle}</p>}
      </div>
    </section>
  )
}
