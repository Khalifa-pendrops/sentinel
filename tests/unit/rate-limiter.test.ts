import { describe, expect, it } from 'vitest';
import { SlidingWindowRateLimiter } from '../../apps/ingestion/src/rate-limit.js';

describe('SlidingWindowRateLimiter', () => {
  it('allows requests up to the limit and rejects excess with retry-after', () => {
    const limiter = new SlidingWindowRateLimiter({ maxRequests: 3, windowMs: 60_000 });
    const t0 = 1_000_000;

    expect(limiter.check('key_a', t0).allowed).toBe(true);
    expect(limiter.check('key_a', t0 + 100).remaining).toBe(1);
    expect(limiter.check('key_a', t0 + 200).remaining).toBe(0);

    const blocked = limiter.check('key_a', t0 + 300);
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
    expect(blocked.retryAfterSeconds).toBe(60);

    // Different API key has an independent bucket
    expect(limiter.check('key_b', t0 + 300).allowed).toBe(true);
  });

  it('recovers capacity once old requests fall outside the sliding window', () => {
    const limiter = new SlidingWindowRateLimiter({ maxRequests: 2, windowMs: 10_000 });
    const t0 = 1_000_000;

    expect(limiter.check('key_a', t0).allowed).toBe(true);
    expect(limiter.check('key_a', t0 + 1_000).allowed).toBe(true);
    expect(limiter.check('key_a', t0 + 2_000).allowed).toBe(false);

    // At t0 + 10_001, the first request has expired
    const recovered = limiter.check('key_a', t0 + 10_001);
    expect(recovered.allowed).toBe(true);
    expect(recovered.remaining).toBe(0);
  });

  it('allows all requests when maxRequests is 0 (disabled)', () => {
    const limiter = new SlidingWindowRateLimiter({ maxRequests: 0, windowMs: 60_000 });
    expect(limiter.check('key_a', 1_000).allowed).toBe(true);
    expect(limiter.check('key_a', 1_001).allowed).toBe(true);
  });
});
