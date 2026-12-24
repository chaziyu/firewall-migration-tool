import { useMemo, useState, type FormEvent } from 'react'
import { PacketTraceResult } from './components/PacketTraceResult'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { runPacketTrace } from '../source/sourceApi'
import type { PacketTraceResponse } from '../source/types'
import type { ReportRow } from './reportFormatting'
import { extractSimulatorOptions, extractTraceIngressOptions } from './simulatorOptions'

export function PacketTracePanel({
  vendor,
  sourceEvidence,
  sections,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  sections: ReportRow
}) {
  const isFortiGate = vendor === 'fortigate'
  const options = useMemo(() => extractSimulatorOptions(sections), [sections])

  const [srcIp, setSrcIp] = useState('')
  const [dstIp, setDstIp] = useState('')
  const [protocol, setProtocol] = useState('tcp')
  const [dstPort, setDstPort] = useState('443')
  const [vdom, setVdom] = useState('')
  const [ingressInterface, setIngressInterface] = useState('')
  const [virtualRouter, setVirtualRouter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<PacketTraceResponse | null>(null)
  const [resultVdom, setResultVdom] = useState('')

  const ingressOptions = useMemo(() => extractTraceIngressOptions(sections, vdom), [sections, vdom])
  const eligibleIngress = ingressOptions.filter(option => !option.disabled)
  const unavailableIngress = ingressOptions.filter(option => option.disabled)
  const invalidIngress = Boolean(ingressInterface && !eligibleIngress.some(option => option.name === ingressInterface))
  const reverseCandidates = new Set(result?.ingress_candidates ?? [])
  const candidateOptions = eligibleIngress.filter(option => reverseCandidates.has(option.name))
  const otherOptions = eligibleIngress.filter(option => !reverseCandidates.has(option.name))

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    if (loading || (isFortiGate && invalidIngress)) return
    setResult(null)
    setLoading(true)
    setError(null)
    try {
      const res = await runPacketTrace(vendor, sourceEvidence, {
        src_ip: srcIp.trim(),
        dst_ip: dstIp.trim(),
        protocol,
        dst_port: protocol === 'icmp' || protocol === 'any' ? '' : dstPort.trim(),
        ...(isFortiGate ? { vdom: vdom || undefined, ingress_interface: ingressInterface || undefined } : { virtual_router: virtualRouter }),
        check_return: true,
      })
      if (!res.valid) {
        setError(res.error || 'Invalid packet trace parameters.')
        setResult(null)
      } else {
        setResultVdom(isFortiGate ? res.trace_vdom || vdom : '')
        setResult(res)
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Packet trace failed')
    } finally {
      setLoading(false)
    }
  }

  const inputPanel = (
    <form className="fw-sim-form fw-trace-form" aria-label="End-to-end packet flow simulator" onSubmit={(e) => void handleSubmit(e)}>
      <div className="fw-sim-grid">
        <label className="fw-sim-field">
          <span>Source IPv4</span>
          <input
            type="text"
            value={srcIp}
            onChange={(e) => { setSrcIp(e.target.value); setResult(null); setError(null) }}
            placeholder="e.g. 10.10.10.25"
            required
          />
        </label>
        <label className="fw-sim-field">
          <span>Destination IPv4 (pre-NAT)</span>
          <input
            type="text"
            value={dstIp}
            onChange={(e) => setDstIp(e.target.value)}
            placeholder="e.g. 8.8.8.8"
            required
          />
        </label>
        <label className="fw-sim-field">
          <span>Protocol</span>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="any">Any</option>
          </select>
        </label>
        <label className="fw-sim-field">
          <span>Destination port</span>
          <input
            type="text"
            value={dstPort}
            onChange={(e) => setDstPort(e.target.value)}
            placeholder="443"
            disabled={protocol === 'icmp' || protocol === 'any'}
          />
        </label>
        {isFortiGate && options.vdoms.length > 1 && (
          <label className="fw-sim-field">
            <span>VDOM</span>
            <select value={vdom} onChange={(e) => { setVdom(e.target.value); setIngressInterface(''); setResult(null); setError(null) }}>
              <option value="">All VDOMs</option>
              {options.vdoms.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </label>
        )}
        {!isFortiGate && options.virtualRouters.length > 0 && (
          <label className="fw-sim-field">
            <span>Virtual / Logical Router</span>
            <select value={virtualRouter} onChange={(e) => setVirtualRouter(e.target.value)}>
              <option value="all">All Routers</option>
              {options.virtualRouters.map((vr) => <option key={vr} value={vr}>{vr}</option>)}
            </select>
          </label>
        )}
      </div>

      <div className="fw-sim-actions fw-trace-actions">
        {isFortiGate && (
          <label className="fw-sim-field">
            <span>Ingress interface</span>
            <select value={ingressInterface} onChange={(e) => setIngressInterface(e.target.value)}>
              <option value="">Auto (reverse route)</option>
              {candidateOptions.length > 0 && <optgroup label="Reverse-route candidates">{candidateOptions.map(option => <option key={option.name} value={option.name}>{option.name}</option>)}</optgroup>}
              {otherOptions.length > 0 && <optgroup label={candidateOptions.length ? 'Other interfaces' : 'Interfaces'}>{otherOptions.map(option => <option key={option.name} value={option.name}>{option.name}{option.verified ? '' : ' (eligibility unverified)'}</option>)}</optgroup>}
              {unavailableIngress.length > 0 && <optgroup label="Unavailable interfaces">{unavailableIngress.map(option => <option key={option.name} value={option.name} disabled>{option.name} — {option.reason}</option>)}</optgroup>}
              {invalidIngress && !ingressOptions.some(option => option.name === ingressInterface) && <option value={ingressInterface} disabled>{ingressInterface} — outside selected scope</option>}
            </select>
          </label>
        )}
        <button type="submit" className="primary-button button-compact" disabled={loading || !srcIp.trim() || !dstIp.trim() || (isFortiGate && invalidIngress)}>
          {loading ? 'Tracing…' : 'Trace Packet'}
        </button>
      </div>
    </form>
  )

  const resultPanel = result?.valid ? (
    <PacketTraceResult result={result} sections={sections} sourceEvidence={sourceEvidence} vdom={resultVdom} />
  ) : undefined

  return (
    <ToolRunnerTemplate
      title="Packet Trace"
      description="Evaluate packet handling against the loaded configuration. Live reachability is not tested."
      inputPanel={inputPanel}
      resultPanel={resultPanel}
      loading={loading}
      loadingLabel="Tracing packet…"
      error={error}
      hideEmptyResult
    />
  )
}
