import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api/mockApi'
import type { DecisionKind, TimelineEvent } from '../types'

type DecisionFilter = 'all' | DecisionKind

const DECISION_STYLE: Record<DecisionKind, { mark: string; text: string; tone: string }> = {
  permit: { mark: '✓', text: 'Permitted', tone: 'allowed' },
  allow: { mark: '✓', text: 'Allowed', tone: 'allowed' },
  forbid: { mark: '✕', text: 'Forbidden', tone: 'blocked' },
  deny: { mark: '✕', text: 'Denied', tone: 'blocked' },
  blocked: { mark: '✕', text: 'Blocked', tone: 'blocked' },
  'require-approval': { mark: '?', text: 'Approval required', tone: 'warn' },
  warn: { mark: '!', text: 'Warning', tone: 'warn' },
}

function decisionBadge(decision: DecisionKind) {
  const style = DECISION_STYLE[decision] ?? { mark: '?', text: String(decision), tone: 'info' }
  return (
    <span className={`badge ${style.tone}`} aria-label={`Decision: ${style.text}`}>
      <span aria-hidden="true">{style.mark}</span> {style.text}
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

  return (
    <section className="screen" onKeyDown={e => { if (e.key === 'Escape' && selected) closeDetail() }}>
      <h1>Timeline</h1>
      <p className="subtitle">Chronological decisions/reasons derived from admin audit/task data when available (ts/task_id/tool/decision/digests)</p>
      <div className="panel filters" role="search" aria-label="Timeline filters">
        <button className="btn" type="button" onClick={() => void load()} disabled={loading}>Refresh</button>
        <span className={`badge ${source === 'live' ? 'healthy' : 'info'}`}>{source}</span>
        <label>Search <input placeholder="action/reason/id/tool" value={query} onChange={e => setQuery(e.target.value)} /></label>
        <label>Decision <select value={decision} onChange={e => setDecision(e.target.value as DecisionFilter)}>
          <option value="all">all</option><option value="permit">permit</option><option value="require-approval">require-approval</option><option value="forbid">forbid</option><option value="warn">warn</option>
        </select></label>
        <label>Actor <select value={actor} onChange={e => setActor(e.target.value)}>{actors.map(a => <option key={a} value={a}>{a}</option>)}</select></label>
        <span className="muted" role="status">{filtered.length} events · {totalTokens} tokens</span>
      </div>
      {error && <div className="panel" role="status"><span className="badge warn">gateway error</span> <span className="muted">{error} (showing fallback data)</span></div>}
      {selected && (
        <div id="timeline-detail" className="panel" role="region" aria-label={`Details for event ${selected.id}`}>
          <div className="stream-head">
            <strong>{selected.api?.tool ?? selected.action} · {selected.id}</strong>
            <button type="button" className="btn" onClick={closeDetail}>Close</button>
          </div>
          <p>{decisionBadge(selected.decision)} <span className="muted mono">{selected.api?.ts ?? selected.time}</span></p>
          <p><strong>Policy reason:</strong> {selected.api?.reason ?? selected.reason}</p>
          <table aria-label="Selected event audit fields"><tbody>
            <tr><th scope="row">Task</th><td className="mono">{selected.api?.task_id ?? selected.taskId ?? '—'}</td></tr>
            <tr><th scope="row">Args digest</th><td className="mono">{selected.api?.args_digest || '—'}</td></tr>
            <tr><th scope="row">Result digest</th><td className="mono">{selected.api?.result_digest || '—'}</td></tr>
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
          <table aria-label="Timeline of decisions">
            <caption className="sr-only">Timeline events with decision, reason, and admin API-aligned audit fields</caption>
            <thead><tr><th scope="col">Seq</th><th scope="col">Time</th><th scope="col">Task</th><th scope="col">Tool/Action</th><th scope="col">Decision</th><th scope="col">Reason</th><th scope="col">Args digest</th><th scope="col">Result digest</th><th scope="col">Tokens</th><th scope="col">Detail</th></tr></thead>
            <tbody>
              {filtered.map(e => (
                <tr key={e.id}>
                  <td className="mono">{e.seq ?? '—'}</td>
                  <td className="muted mono">{e.api?.ts ?? e.time}</td>
                  <td className="mono">{e.api?.task_id ?? e.taskId ?? '—'}</td>
                  <td><strong>{e.api?.tool ?? e.action}</strong><div className="muted small">{e.actor}</div></td>
                  <td>{decisionBadge(e.decision)}</td>
                  <td>{e.api?.reason ?? e.reason}</td>
                  <td className="mono muted">{e.api?.args_digest || '—'}</td>
                  <td className="mono muted">{e.api?.result_digest || '—'}</td>
                  <td>{e.tokens}</td>
                  <td><button type="button" className="as-btn" aria-expanded={selected?.id === e.id} aria-controls={selected?.id === e.id ? 'timeline-detail' : undefined} onClick={ev => openDetail(e, ev.currentTarget)}>Details</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  )
}
