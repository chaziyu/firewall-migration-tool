import { useMemo, useState, type FormEvent } from 'react'
import { Button } from '../../components/common/Button'
import { FormGrid } from '../../components/common/FormGrid'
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
  const isAsa = vendor === 'cisco_asa'
  const asaContexts = useMemo(() => [...new Set((Array.isArray(sections.interfaces) ? sections.interfaces : []).map(row => String(row.scope ?? 'global')))].sort(), [sections])
  const options = useMemo(() => extractSimulatorOptions(sections), [sections])

  const [srcIp, setSrcIp] = useState('')
  const [dstIp, setDstIp] = useState('')
  const [protocol, setProtocol] = useState('tcp')
  const [dstPort, setDstPort] = useState('443')
  const [vdom, setVdom] = useState('')
  const [ingressInterface, setIngressInterface] = useState('')
  const [virtualRouter, setVirtualRouter] = useState('all')
  const [policyScope, setPolicyScope] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<PacketTraceResponse | null>(null)
  const [resultVdom, setResultVdom] = useState('')

  const ingressOptions = useMemo(() => {
    if (!isAsa) return extractTraceIngressOptions(sections, vdom)
    const rows = Array.isArray(sections.interfaces) ? sections.interfaces : []
    const scoped = rows.filter(row => !policyScope || String(row.scope ?? 'global') === policyScope)
    return extractTraceIngressOptions({ interfaces: scoped.map(row => ({ ...row, name: row.display_name ?? row.name })) })
  }, [sections, vdom, isAsa, policyScope])
  const eligibleIngress = ingressOptions.filter(option => !option.disabled)
  const unavailableIngress = ingressOptions.filter(option => option.disabled)
  const invalidIngress = Boolean(ingressInterface && !eligibleIngress.some(option => option.name === ingressInterface))
  const reverseCandidates = new Set(result?.ingress_candidates ?? [])
  const candidateOptions = eligibleIngress.filter(option => reverseCandidates.has(option.name))
  const otherOptions = eligibleIngress.filter(option => !reverseCandidates.has(option.name))

  function clearResult() { setResult(null); setError(null) }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    if (loading || ((isFortiGate || isAsa) && invalidIngress)) return
    setResult(null)
    setLoading(true)
    setError(null)
    try {
      const res = await runPacketTrace(vendor, sourceEvidence, {
        src_ip: srcIp.trim(),
        dst_ip: dstIp.trim(),
        protocol,
        dst_port: protocol === 'icmp' || protocol === 'any' ? '' : dstPort.trim(),
        ...(isFortiGate ? { vdom: vdom || undefined, ingress_interface: ingressInterface || undefined }
          : isAsa ? { context: policyScope || undefined, ingress_interface: ingressInterface || undefined }
          : { virtual_router: virtualRouter, scope: policyScope || undefined }),
        check_return: true,
      })
      if (!res.valid) {
        setError(res.error || 'Invalid packet trace parameters.')
        setResult(null)
      } else {
        setResultVdom(isFortiGate ? res.trace_vdom || vdom : isAsa ? res.trace_context || policyScope : '')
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
      <FormGrid className="fw-sim-grid">
        <label className="ui-form-field">
          <span>Source IPv4</span>
          <input
            type="text"
            value={srcIp}
            disabled={loading} onChange={(e) => { setSrcIp(e.target.value); setResult(null); setError(null) }}
            placeholder="e.g. 10.10.10.25"
            required
          />
        </label>
        <label className="ui-form-field">
          <span>Destination IPv4 (pre-NAT)</span>
          <input
            type="text"
            value={dstIp}
            disabled={loading} onChange={(e) => { setDstIp(e.target.value); clearResult() }}
            placeholder="e.g. 8.8.8.8"
            required
          />
        </label>
        <label className="ui-form-field">
          <span>Protocol</span>
          <select value={protocol} disabled={loading} onChange={(e) => { setProtocol(e.target.value); clearResult() }}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="any">Any (broad match)</option>
          </select>
        </label>
        <label className="ui-form-field">
          <span>Destination port</span>
          <input
            type="text"
            value={protocol === 'icmp' || protocol === 'any' ? '' : dstPort}
            onChange={(e) => { setDstPort(e.target.value); clearResult() }}
            placeholder={protocol === 'icmp' || protocol === 'any' ? 'Not applicable' : '443'}
            disabled={loading || protocol === 'icmp' || protocol === 'any'}
          />
        </label>
        {isFortiGate && options.vdoms.length > 1 && (
          <label className="ui-form-field">
            <span>VDOM</span>
            <select value={vdom} disabled={loading} onChange={(e) => { setVdom(e.target.value); setIngressInterface(''); setResult(null); setError(null) }}>
              <option value="">All VDOMs</option>
              {options.vdoms.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </label>
        )}
        {!isFortiGate && (isAsa ? asaContexts.length > 0 : options.scopes?.length > 0) && (
          <label className="ui-form-field">
            <span>{isAsa ? 'Security context' : 'Policy scope'}</span>
            <select value={policyScope} disabled={loading} onChange={e => { setPolicyScope(e.target.value); setIngressInterface(''); clearResult() }}>
              <option value="">All scopes</option>
              {(isAsa ? asaContexts : options.scopes).map(scope => <option key={scope} value={scope}>{scope}</option>)}
            </select>
          </label>
        )}
        {!isFortiGate && !isAsa && options.virtualRouters.length > 0 && (
          <label className="ui-form-field">
            <span>Virtual / Logical Router</span>
            <select value={virtualRouter} disabled={loading} onChange={(e) => { setVirtualRouter(e.target.value); clearResult() }}>
              <option value="all">All Routers</option>
              {options.virtualRouters.map((vr) => <option key={vr} value={vr}>{vr}</option>)}
            </select>
          </label>
        )}
      </FormGrid>

      <div className="fw-sim-actions fw-trace-actions">
        {(isFortiGate || isAsa) && (
          <label className="ui-form-field">
            <span>Ingress interface</span>
            <select value={ingressInterface} disabled={loading} onChange={(e) => { setIngressInterface(e.target.value); clearResult() }}>
              <option value="">Auto (reverse route)</option>
              {candidateOptions.length > 0 && <optgroup label="Reverse-route candidates">{candidateOptions.map(option => <option key={option.name} value={option.name}>{option.name}</option>)}</optgroup>}
              {otherOptions.length > 0 && <optgroup label={candidateOptions.length ? 'Other interfaces' : 'Interfaces'}>{otherOptions.map(option => <option key={option.name} value={option.name}>{option.name}{option.verified ? '' : ' (eligibility unverified)'}</option>)}</optgroup>}
              {unavailableIngress.length > 0 && <optgroup label="Unavailable interfaces">{unavailableIngress.map(option => <option key={option.name} value={option.name} disabled>{option.name} — {option.reason}</option>)}</optgroup>}
              {invalidIngress && !ingressOptions.some(option => option.name === ingressInterface) && <option value={ingressInterface} disabled>{ingressInterface} — outside selected scope</option>}
            </select>
          </label>
        )}
        <Button type="submit" variant="primary" size="compact" disabled={loading || !srcIp.trim() || !dstIp.trim() || ((isFortiGate || isAsa) && invalidIngress)}>
          {loading ? 'Tracing…' : 'Trace Packet'}
        </Button>
      </div>
    </form>
  )

  const resultPanel = result?.valid ? (
    <PacketTraceResult result={result} sections={sections} sourceEvidence={sourceEvidence} vdom={resultVdom} />
  ) : undefined

  return (
    <ToolRunnerTemplate
      title="Packet Trace"
      description="Evaluate a configured IPv4 packet path. Session state, runtime routing and live reachability are not tested."
      inputPanel={inputPanel}
      resultPanel={resultPanel}
      loading={loading}
      loadingLabel="Tracing packet…"
      error={error}
      hideEmptyResult
    />
  )
}
