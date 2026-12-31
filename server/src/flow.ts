// flow.ts - Flow control for relayed traffic (a token bucket per session, and credit accounting towards the Probe).
//
// The policy is "delay, never refuse": hold back sending and stop reading from the sender, so that TCP backpressure makes the sender wait.
// Volume alone never closes a session. Only when sending makes no progress at all for slowPeerMs does the caller close it with slow_peer.

/**
 * Memory charged for each frame that waits to be written to a socket, on top of its payload. A waiting frame costs a few hundred bytes of bookkeeping
 * however small it is, so limits that count only the payload would let a peer fill the memory with 1-byte frames
 */
export const FRAME_OVERHEAD = 512;

const CHUNK_BYTES = 4096;

/**
 * Queue of the bytes on their way from the Probe to the Commander. The relayed data is a byte stream, so frame boundaries carry no meaning:
 * small payloads that have to wait are collected in chunks. That keeps the memory used in proportion to the number of bytes, whatever the frame size.
 */
export class ByteQueue {
  private chunks: Array<{ buf: Buffer; used: number }> = [];
  /** Number of bytes waiting */
  bytes = 0;

  /** Number of chunks waiting */
  get length(): number {
    return this.chunks.length;
  }

  /** Copies the payload (it still points into the Buffer of the received frame, which must not be kept) */
  push(payload: Buffer): void {
    this.bytes += payload.length;
    const last = this.chunks[this.chunks.length - 1];
    if (last && last.used + payload.length <= last.buf.length) {
      payload.copy(last.buf, last.used);
      last.used += payload.length;
      return;
    }
    // A payload that does not have to wait behind others is normally sent right away, so do not reserve a whole chunk for it
    if (this.chunks.length === 0 || payload.length > CHUNK_BYTES / 2) {
      this.chunks.push({ buf: Buffer.from(payload), used: payload.length });
      return;
    }
    const buf = Buffer.allocUnsafeSlow(CHUNK_BYTES);
    payload.copy(buf);
    this.chunks.push({ buf, used: payload.length });
  }

  shift(): Buffer {
    const c = this.chunks.shift() as { buf: Buffer; used: number };
    this.bytes -= c.used;
    return c.buf.subarray(0, c.used);
  }

  clear(): void {
    this.chunks = [];
    this.bytes = 0;
  }
}

/** Clock (replaced in tests) */
export type Clock = () => number;

/**
 * Token bucket. take() deducts even when too few tokens remain (the balance goes negative, i.e. a debt). While in debt, waitMs() is positive and the caller waits.
 * A debt of up to one frame (at most maxFrameBytes) is allowed, so a frame larger than the burst does not get stuck.
 */
export class TokenBucket {
  private tokens: number;
  private last: number;

  constructor(
    private readonly rate: number,
    private readonly burst: number,
    private readonly now: Clock = Date.now,
  ) {
    this.tokens = burst;
    this.last = now();
  }

  private refill(): void {
    const t = this.now();
    const dt = t - this.last;
    if (dt > 0) {
      this.tokens = Math.min(this.burst, this.tokens + (dt * this.rate) / 1000);
      this.last = t;
    }
  }

  /** Whether sending is allowed right now (no debt) */
  ready(): boolean {
    this.refill();
    return this.tokens >= 0;
  }

  take(n: number): void {
    this.refill();
    this.tokens -= n;
  }

  /** Time until the debt is paid off (milliseconds; 0 = can send now) */
  waitMs(): number {
    this.refill();
    return this.tokens >= 0 ? 0 : Math.ceil((-this.tokens * 1000) / this.rate);
  }

  /** For tests: tokens currently remaining */
  available(): number {
    this.refill();
    return this.tokens;
  }
}

/**
 * Per-session credit accounting for the Probe -> Commander direction.
 * - The Probe may send as much as the window given in open, and after that only as much as the server returns with {type:"credit", session, bytes}.
 * - inflight = bytes received from the Probe and not yet returned as credit (the server's queue + data waiting to be sent to the Commander + data already sent but not yet returned).
 * - Only what has left the server may be returned (inflight - queue - data waiting to be sent to the Commander). Returns that are too small are batched (minGrant).
 */
export class CreditLedger {
  inflight = 0;

  constructor(
    readonly window: number,
    private readonly minGrant: number = Math.max(16 * 1024, Math.floor(window / 8)),
  ) {}

  received(n: number): void {
    this.inflight += n;
  }

  /** The queue exceeds the window (the Probe is not respecting its credit) */
  overflowing(queued: number): boolean {
    return queued > this.window;
  }

  /**
   * Number of bytes to return (0 = nothing to return yet). The returned amount is deducted from inflight.
   * Small returns are batched up to minGrant (so that not every small reply triggers a credit message). If the Probe's remaining credit is about to fall below minGrant, even a small amount is returned.
   */
  grant(queued: number, peerBuffered: number): number {
    const releasable = this.inflight - queued - peerBuffered;
    if (releasable <= 0) return 0;
    if (releasable < this.minGrant && this.inflight < this.window - this.minGrant) return 0;
    this.inflight -= releasable;
    return releasable;
  }
}
