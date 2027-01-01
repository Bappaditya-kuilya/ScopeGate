import { useEffect, useMemo, useRef, useState } from 'react'
import { isApiConfigured } from '../api/config'
import { Icon } from '../icons'
import type { IconProps } from '../icons'
import { api } from '../api/mockApi'
import type { DecisionKind, TimelineEvent } from '../types'

type DecisionFilter = 'all' | DecisionKind
type DecisionIcon = IconProps['name']

const DECISION_STYLE: Record<DecisionKind, { mark: string; text: string; tone: string; icon?: DecisionIcon }> = {
  permit: { mark: '✓', text: 'Permitted', tone: 'permit', icon: 'task' },
  allow: { mark: '✓', text: 'Allowed', tone: 'allow', icon: 'task' },
  forbid: { mark: '✕', text: 'Forbidden', tone: 'forbid', icon: 'policy' },
  deny: { mark: '✕', text: 'Denied', tone: 'deny', icon: 'policy' },
  blocked: { mark: '✕', text: 'Blocked', tone: 'blocked', icon: 'policy' },
  'require-approval': { mark: '?', text: 'Approval required', tone: 'require-approval', icon: 'approval' },
  warn: { mark: '!', text: 'Warning', tone: 'warn' },
}

function decisionBadge(decision: DecisionKind) {
  const style = DECISION_STYLE[decision] ?? { mark: '?', text: String(decision), tone: 'info' }
  return (
    <span className={`badge ${style.tone}`} aria-label={`Decision: ${style.text}`}>
      {style.icon ? <Icon name={style.icon} /> : <span aria-hidden="true">{style.mark}</span>} {style.text}
    </span>
  )
}

export default function Timeline() {
  const [events, setEvents] = useState<TimelineEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [source, setSource] = useState<'live' | 'mock'>('mock')
  const [query, setQuery] = useState('')
  const [decision, setDecision] = useState<DecisionFilter>('all')
  const [actor, setActor] = useState('all')
  const [selected, setSelected] = useState<TimelineEvent | null>(null)
  const triggerRef = useRef<HTMLButtonElement | null>(null)

  const load = async () => {
    setLoading(true)
    const res = await api.getTimeline()
    setEvents(res.data)
    setSource(res.source)
    setError(res.error || null)
    setLoading(false)
  }
  useEffect(() => { void load() }, [])

  const actors = useMemo(() => ['all', ...Array.from(new Set(events.map(e => e.actor)))], [events])
  const filtered = events.filter(e =>
    (decision === 'all' || e.decision === decision) &&
    (actor === 'all' || e.actor === actor) &&
    (!query || `${e.id} ${e.action} ${e.reason} ${e.api?.tool ?? ''}`.toLowerCase().includes(query.toLowerCase()))
  )
  const totalTokens = filtered.reduce((s, e) => s + e.tokens, 0)
  const hasFilters = query !== '' || decision !== 'all' || actor !== 'all'
  const clearFilters = () => { setQuery(''); setDecision('all'); setActor('all') }
  const openDetail = (event: TimelineEvent, trigger: HTMLButtonElement) => {
    triggerRef.current = trigger
    setSelected(event)
  }
  const closeDetail = () => {
    setSelected(null)
    triggerRef.current?.focus()
    triggerRef.current = null
  }

  const configured = isApiConfigured()
  const sourceLabel = source === 'live' ? 'live' : configured ? 'mock fallback' : 'mock'
  const sourceTone = source === 'live' ? 'healthy' : configured ? 'warn' : 'info'

  return (
    <section className="screen" onKeyDown={e => { if (e.key === 'Escape' && selected) closeDetail() }}>
      <h1 className="h1">Timeline</h1>
      <p className="subtitle">Chronological decisions/reasons derived from admin audit/task data when available (ts/task_id/tool/decision/digests)</p>
      <div className="panel filters" role="search" aria-label="Timeline filters">
        <button className="btn" type="button" onClick={() => void load()} disabled={loading}>Refresh</button>
        <span className={`badge ${sourceTone}`}>{sourceLabel}</span>
        <label>Search <input className="glass-input" placeholder="action/reason/id/tool" value={query} onChange={e => setQuery(e.target.value)} /></label>
        <label>Decision <select value={decision} onChange={e => setDecision(e.target.value as DecisionFilter)}>
          <option value="all">all</option><option value="permit">permit</option><option value="require-approval">require-approval</option><option value="forbid">forbid</option><option value="warn">warn</option>
        </select></label>
        <label>Actor <select value={actor} onChange={e => setActor(e.target.value)}>{actors.map(a => <option key={a} value={a}>{a}</option>)}</select></label>
        <span className="muted" role="status">{filtered.length} events · {totalTokens} tokens</span>
      </div>
      {error && <div className="panel" role="status"><span className="badge warn">gateway error</span> <span className="muted">{error} (showing fallback data)</span></div>}
      {selected && (
        <div id="timeline-detail" className="panel glass-panel" role="region" aria-label={`Details for event ${selected.id}`}>
          <div className="stream-head glass-panel">
            <strong>{selected.api?.tool ?? selected.action} · {selected.id}</strong>
            <button type="button" className="btn" onClick={closeDetail}>Close</button>
          </div>
          <p>{decisionBadge(selected.decision)} <span className="muted mono">{selected.api?.ts ?? selected.time}</span></p>
          <p><strong>Policy reason:</strong> {selected.api?.reason ?? selected.reason}</p>
          <table className="table" aria-label="Selected event audit fields"><tbody>
            <tr className="tr"><th className="th" scope="row">Task</th><td className="td mono">{selected.api?.task_id ?? selected.taskId ?? '—'}</td></tr>
            <tr className="tr"><th className="th" scope="row">Args digest</th><td className="td mono">{selected.api?.args_digest || '—'}</td></tr>
            <tr className="tr"><th className="th" scope="row">Result digest</th><td className="td mono">{selected.api?.result_digest || '—'}</td></tr>
          </tbody></table>
        </div>
      )}
      <div className="panel">
        {loading ? <p className="muted">Loading timeline…</p> : filtered.length === 0 ? (
          <div role="status">
            <p className="muted">{events.length === 0
              ? 'No timeline events yet. Click Refresh to reload; the dashboard falls back to mock events when no gateway is configured.'
              : 'No events match the current filters. Clear the filters or choose another decision/actor.'}</p>
            {hasFilters && <button type="button" className="btn" onClick={clearFilters}>Clear filters</button>}
          </div>
        ) : (
          <table className="table" aria-label="Timeline of decisions">
            <caption className="sr-only">Timeline events with decision, reason, and admin API-aligned audit fields</caption>
            <thead><tr className="tr"><th className="th" scope="col">Seq</th><th className="th" scope="col">Time</th><th className="th" scope="col">Task</th><th className="th" scope="col">Tool/Action</th><th className="th" scope="col">Decision</th><th className="th" scope="col">Reason</th><th className="th" scope="col">Args digest</th><th className="th" scope="col">Result digest</th><th className="th" scope="col">Tokens</th><th className="th" scope="col">Detail</th></tr></thead>
            <tbody>
              {filtered.map(e => (
                <tr className="tr" key={e.id}>
                  <td className="td mono">{e.seq ?? '—'}</td>
                  <td className="td muted mono">{e.api?.ts ?? e.time}</td>
                  <td className="td mono">{e.api?.task_id ?? e.taskId ?? '—'}</td>
                  <td className="td"><Icon name="task" /> <strong>{e.api?.tool ?? e.action}</strong><div className="muted small">{e.actor}</div></td>
                  <td className="td">{decisionBadge(e.decision)}</td>
                  <td className="td">{e.api?.reason ?? e.reason}</td>
                  <td className="td mono muted">{e.api?.args_digest || '—'}</td>
                  <td className="td mono muted">{e.api?.result_digest || '—'}</td>
                  <td className="td">{e.tokens}</td>
                  <td className="td"><button type="button" className="as-btn" aria-expanded={selected?.id === e.id} aria-controls={selected?.id === e.id ? 'timeline-detail' : undefined} onClick={ev => openDetail(e, ev.currentTarget)}>Details</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  )
}
