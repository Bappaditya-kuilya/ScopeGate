import { useEffect, useRef, useState } from 'react'
import { client } from './client'
import { API_TOKEN, isApiConfigured } from './config'
import { mockStreamEvents } from './mockData'
import { readSseStream, type ParsedSseFrame } from './sse'
import type { StreamEvent } from '../types'

export type StreamStatus = 'connecting' | 'open' | 'error' | 'fallback'

function normalize(frame: ParsedSseFrame): StreamEvent {
  try {
    const parsed = JSON.parse(frame.data) as Record<string, any>
    const kind = String(parsed?.kind ?? parsed?.type ?? frame.event ?? 'event')
    const type = kind.includes('approval')
      ? 'approval'
      : kind.includes('task')
        ? 'task'
        : kind.includes('upstream')
          ? 'upstream'
          : kind.includes('audit')
            ? 'audit'
            : kind
    const ts = String(parsed?.ts ?? parsed?.time ?? parsed?.created_at ?? new Date().toISOString())
    return {
      type,
      id: String(parsed?.id ?? parsed?.seq ?? parsed?.event_id ?? frame.id ?? parsed?.task_id ?? Date.now()),
      ts,
      summary: String(parsed?.summary ?? parsed?.message ?? parsed?.detail ?? parsed?.reason ?? frame.data),
      kind,
      message: parsed?.message,
      task_id: parsed?.task_id ?? null,
    }
  } catch {
    const txt = String(frame.data || frame.comment || 'event')
    if (frame.keepalive || txt === 'keepalive') {
      return { type: 'keepalive', id: String(Date.now()), ts: new Date().toISOString(), summary: txt || 'keepalive' }
    }
    return { type: 'audit', id: frame.id ?? String(Date.now()), ts: new Date().toISOString(), summary: txt }
  }
}

async function readErrorDetail(res: Response): Promise<string> {
  try {
    const ct = res.headers.get('content-type') || ''
    if (ct.includes('application/json')) {
      const json = await res.json() as Record<string, unknown>
      const msg = json?.error ?? json?.message
      if (typeof msg === 'string' && msg.trim()) return msg.trim()
    } else {
      const text = (await res.text()).trim()
      if (text) return text.slice(0, 200)
    }
  } catch { /* ignore body read error */ }
  return ''
}

function isEventStreamContentType(header: string | null): boolean {
  return (header ?? '').split(';')[0].trim().toLowerCase() === 'text/event-stream'
}

function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError')
}

export function useStream(enabled = true) {
  const [events, setEvents] = useState<StreamEvent[]>([])
  const [status, setStatus] = useState<StreamStatus>('connecting')
  const [error, setError] = useState<string | null>(null)
  const [source, setSource] = useState<'live' | 'mock'>('live')
  const [keepaliveCount, setKeepaliveCount] = useState(0)
  const [lastKeepalive, setLastKeepalive] = useState<string | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const retryRef = useRef(0)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    if (!enabled) return
    let cancelled = false

    const abortActive = () => {
      const ctrl = controllerRef.current
      controllerRef.current = null
      if (ctrl && !ctrl.signal.aborted) {
        try { ctrl.abort() } catch { /* ignore */ }
      }
    }

    const loadFallback = async (msg?: string) => {
      if (cancelled) return
      abortActive()
      try {
        const data = await mockStreamEvents()
        if (cancelled) return
        setEvents(prev => prev.length ? prev : data)
      } catch { /* ignore mock read errors */ }
      if (cancelled) return
      setStatus('fallback')
      setSource('mock')
      setError(msg || 'using mock stream')
    }

    const scheduleReconnect = (reason?: string) => {
      if (cancelled) return
      const attempt = (retryRef.current += 1)
      if (attempt > 3) {
        void loadFallback('stream unavailable, using mock events')
        return
      }
      setStatus('error')
      setError(reason ? `${reason} (retry ${attempt}/3)` : `stream disconnected (retry ${attempt}/3)`)
      timerRef.current = setTimeout(() => { void connect() }, Math.min(1000 * attempt, 4000))
    }

    const connect = async () => {
      if (cancelled) return
      const url = client.streamUrl()
      if (!isApiConfigured() || !url || typeof fetch === 'undefined') {
        void loadFallback(isApiConfigured() ? 'fetch unavailable' : 'API base URL not configured')
        return
      }

      abortActive()
      const controller = new AbortController()
      controllerRef.current = controller

      const headers: Record<string, string> = { Accept: 'text/event-stream' }
      if (API_TOKEN) headers.Authorization = `Bearer ${API_TOKEN}`

      try {
        setStatus('connecting')
        const res = await fetch(url, {
          method: 'GET',
          headers,
          signal: controller.signal,
          cache: 'no-store',
        })
        if (cancelled || controller.signal.aborted) return

        // Never fall back to mock events on auth errors: surface the error directly.
        if (res.status === 401 || res.status === 403) {
          const detail = await readErrorDetail(res)
          if (cancelled) return
          try { await res.body?.cancel() } catch { /* ignore */ }
          setStatus('error')
          setSource('live')
          setError(
            detail
              ? `HTTP ${res.status} authentication failed: ${detail}`
              : `HTTP ${res.status} authentication failed (check VITE_API_TOKEN)`,
          )
          return
        }

        if (!res.ok) {
          const detail = await readErrorDetail(res)
          try { await res.body?.cancel() } catch { /* ignore */ }
          if (cancelled) return
          scheduleReconnect(detail ? `HTTP ${res.status}: ${detail}` : `HTTP ${res.status}`)
          return
        }

        const contentType = res.headers.get('content-type')
        if (!isEventStreamContentType(contentType)) {
          const mime = (contentType ?? '').split(';')[0].trim() || 'missing'
          if (res.body && typeof res.body.cancel === 'function') {
            void res.body.cancel().catch(() => { /* ignore */ })
          }
          if (cancelled) return
          scheduleReconnect(`unexpected content-type: ${mime}`)
          return
        }

        if (!res.body || typeof res.body.getReader !== 'function') {
          scheduleReconnect('stream response body unavailable')
          return
        }

        retryRef.current = 0
        setStatus('open')
        setSource('live')
        setError(null)

        await readSseStream(
          res.body,
          (frame) => {
            if (cancelled || controller.signal.aborted) return
            if (frame.keepalive) {
              setKeepaliveCount(c => c + 1)
              setLastKeepalive(new Date().toISOString())
              return
            }
            const n = normalize(frame)
            if (n.type === 'keepalive') {
              setKeepaliveCount(c => c + 1)
              setLastKeepalive(new Date().toISOString())
              return
            }
            setEvents(prev => [n, ...prev].slice(0, 50))
          },
          controller.signal,
        )

        if (!cancelled && !controller.signal.aborted) {
          scheduleReconnect('stream closed')
        }
      } catch (e) {
        if (cancelled || controller.signal.aborted || isAbortError(e)) return
        scheduleReconnect(e instanceof Error ? e.message : 'stream disconnected')
      }
    }

    void connect()
    return () => {
      cancelled = true
      abortActive()
      if (timerRef.current) clearTimeout(timerRef.current)
    }
  }, [enabled])

  return { events, status, error, source, keepaliveCount, lastKeepalive }
}
