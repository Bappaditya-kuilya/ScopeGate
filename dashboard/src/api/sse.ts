export interface ParsedSseFrame {
  event: string
  data: string
  id?: string
  comment?: string
  keepalive: boolean
}

class SseFrameParser {
  private buffer = ''
  private pendingCR = false
  private eventName = ''
  private dataLines: string[] = []
  private commentLines: string[] = []
  private eventId: string | undefined

  push(chunk: string, onFrame: (frame: ParsedSseFrame) => void): void {
    let input = chunk
    if (this.pendingCR) {
      this.pendingCR = false
      if (input.startsWith('\n')) {
        input = input.slice(1)
      }
      this.processLine(this.buffer, onFrame)
      this.buffer = ''
    }

    let i = 0
    while (i < input.length) {
      const ch = input[i]
      if (ch === '\r') {
        if (i === input.length - 1) {
          this.pendingCR = true
          i += 1
          break
        }
        this.processLine(this.buffer, onFrame)
        this.buffer = ''
        i += input[i + 1] === '\n' ? 2 : 1
      } else if (ch === '\n') {
        this.processLine(this.buffer, onFrame)
        this.buffer = ''
        i += 1
      } else {
        this.buffer += ch
        i += 1
      }
    }
  }

  finish(onFrame: (frame: ParsedSseFrame) => void): void {
    if (this.pendingCR) {
      this.pendingCR = false
      this.processLine(this.buffer, onFrame)
      this.buffer = ''
    }
    // Discard any unterminated trailing line or buffered fields without a blank-line delimiter.
    this.buffer = ''
    this.eventName = ''
    this.dataLines = []
    this.commentLines = []
    this.eventId = undefined
  }

  private processLine(line: string, onFrame: (frame: ParsedSseFrame) => void): void {
    if (line === '') {
      this.dispatch(onFrame)
      return
    }
    if (line.startsWith(':')) {
      const raw = line.slice(1)
      this.commentLines.push(raw.startsWith(' ') ? raw.slice(1) : raw)
      return
    }
    const colonIdx = line.indexOf(':')
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx)
    let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1)
    if (value.startsWith(' ')) value = value.slice(1)

    if (field === 'event') {
      this.eventName = value
    } else if (field === 'data') {
      this.dataLines.push(value)
    } else if (field === 'id') {
      if (!value.includes('\0')) this.eventId = value
    }
  }

  private dispatch(onFrame: (frame: ParsedSseFrame) => void): void {
    const hasData = this.dataLines.length > 0
    const hasComment = this.commentLines.length > 0
    if (!hasData && !hasComment) {
      this.eventName = ''
      this.eventId = undefined
      return
    }

    if (hasData) {
      const event = this.eventName || 'message'
      const data = this.dataLines.join('\n')
      const frame: ParsedSseFrame = {
        event,
        data,
        keepalive: event === 'keepalive' || data === 'keepalive',
      }
      if (this.eventId !== undefined) frame.id = this.eventId
      this.eventName = ''
      this.dataLines = []
      this.commentLines = []
      this.eventId = undefined
      onFrame(frame)
      return
    }

    const commentText = this.commentLines.join('\n')
    this.eventName = ''
    this.commentLines = []
    this.eventId = undefined
    onFrame({
      event: 'keepalive',
      data: commentText,
      comment: commentText,
      keepalive: true,
    })
  }
}

export async function readSseStream(
  body: ReadableStream<Uint8Array>,
  onFrame: (frame: ParsedSseFrame) => void,
  signal?: AbortSignal,
): Promise<void> {
  const reader = body.getReader()
  const decoder = new TextDecoder('utf-8')
  const parser = new SseFrameParser()
  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read()
      if (done) break
      if (value) {
        parser.push(decoder.decode(value, { stream: true }), onFrame)
      }
    }
    if (!signal?.aborted) {
      const tail = decoder.decode()
      if (tail) parser.push(tail, onFrame)
      parser.finish(onFrame)
    }
  } finally {
    void reader
      .cancel()
      .catch(() => { /* ignore cancel error on cleanup */ })
      .finally(() => {
        try { reader.releaseLock() } catch { /* ignore */ }
      })
    try { reader.releaseLock() } catch { /* ignore */ }
  }
}
