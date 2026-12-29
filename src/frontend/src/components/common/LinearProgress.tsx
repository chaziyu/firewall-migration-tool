import './LinearProgress.css'

export function LinearProgress({ value, label, detail }: {
  value: number | null
  label: string
  detail?: string
}) {
  const percent = value !== null && Number.isFinite(value) ? Math.round(Math.max(0, Math.min(1, value)) * 100) : null
  return (
    <div className="ui-linear-progress">
      <div className="ui-linear-progress-header">
        <span role="status">{label}</span>
        {percent !== null && <strong>{percent}%</strong>}
      </div>
      <div className="ui-linear-progress-track" role="progressbar" aria-label={label}
        aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent ?? undefined}>
        <div className="ui-linear-progress-fill" style={{ width: percent === null ? '35%' : `${percent}%` }} />
      </div>
      {detail && <p className="ui-linear-progress-detail">{detail}</p>}
    </div>
  )
}
