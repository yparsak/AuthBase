'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createRateLimiter } = require('../app/lib/rateLimiter');

function hit(limiter, ip) {
  const headers = {};
  const res = { set: (name, value) => { headers[name] = value; } };
  let nextArgument = 'not called';
  limiter({ ip }, res, (error) => {
    nextArgument = error;
  });
  return { nextArgument, headers };
}

test('allows up to max requests, then answers 429 with Retry-After', () => {
  const limiter = createRateLimiter({ windowMs: 60_000, max: 2, message: 'slow down' });
  try {
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);

    const blocked = hit(limiter, '1.1.1.1');
    assert.equal(blocked.nextArgument.status, 429);
    assert.equal(blocked.nextArgument.message, 'slow down');
    assert.ok(Number(blocked.headers['Retry-After']) > 0);
  } finally {
    limiter.stop();
  }
});

test('counts each client IP separately', () => {
  const limiter = createRateLimiter({ windowMs: 60_000, max: 1 });
  try {
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);
    assert.equal(hit(limiter, '2.2.2.2').nextArgument, undefined);
    assert.equal(hit(limiter, '1.1.1.1').nextArgument.status, 429);
  } finally {
    limiter.stop();
  }
});

test('starts a new window after windowMs', async () => {
  const limiter = createRateLimiter({ windowMs: 50, max: 1 });
  try {
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);
    assert.equal(hit(limiter, '1.1.1.1').nextArgument.status, 429);
    await new Promise((resolve) => setTimeout(resolve, 80));
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);
  } finally {
    limiter.stop();
  }
});

test('reset() clears all counters', () => {
  const limiter = createRateLimiter({ windowMs: 60_000, max: 1 });
  try {
    hit(limiter, '1.1.1.1');
    assert.equal(hit(limiter, '1.1.1.1').nextArgument.status, 429);
    limiter.reset();
    assert.equal(hit(limiter, '1.1.1.1').nextArgument, undefined);
  } finally {
    limiter.stop();
  }
});
