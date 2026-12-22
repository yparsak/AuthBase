'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { csrfProtection, SESSION_KEY } = require('../app/lib/csrf');

function createRequest({ method = 'POST', session = {}, body, headers = {} } = {}) {
  return { method, session, body, get: (name) => headers[name.toLowerCase()] };
}

function run(req) {
  const res = { locals: {} };
  let nextArgument = 'not called';
  csrfProtection(req, res, (error) => {
    nextArgument = error;
  });
  return { res, nextArgument };
}

test('safe methods pass without a token', () => {
  for (const method of ['GET', 'HEAD', 'OPTIONS']) {
    assert.equal(run(createRequest({ method })).nextArgument, undefined);
  }
});

test('POST without a token is rejected with 403', () => {
  const { nextArgument } = run(createRequest({ session: { [SESSION_KEY]: 'a'.repeat(64) }, body: {} }));
  assert.equal(nextArgument.status, 403);
  assert.equal(nextArgument.code, 'EBADCSRFTOKEN');
});

test('POST with a wrong token is rejected', () => {
  const { nextArgument } = run(
    createRequest({ session: { [SESSION_KEY]: 'a'.repeat(64) }, body: { _csrf: 'b'.repeat(64) } }),
  );
  assert.equal(nextArgument.status, 403);
});

test('POST with a token of a different length is rejected', () => {
  const { nextArgument } = run(
    createRequest({ session: { [SESSION_KEY]: 'a'.repeat(64) }, body: { _csrf: 'a' } }),
  );
  assert.equal(nextArgument.status, 403);
});

test('POST with no session token at all is rejected, even with an empty submitted token', () => {
  const { nextArgument } = run(createRequest({ session: {}, body: { _csrf: '' } }));
  assert.equal(nextArgument.status, 403);
  const withoutBody = run(createRequest({ session: {}, body: undefined }));
  assert.equal(withoutBody.nextArgument.status, 403);
});

test('POST with the right token in the form body passes', () => {
  const token = 'c'.repeat(64);
  const { nextArgument } = run(createRequest({ session: { [SESSION_KEY]: token }, body: { _csrf: token } }));
  assert.equal(nextArgument, undefined);
});

test('POST with the right token in the x-csrf-token header passes', () => {
  const token = 'd'.repeat(64);
  const { nextArgument } = run(
    createRequest({ session: { [SESSION_KEY]: token }, body: {}, headers: { 'x-csrf-token': token } }),
  );
  assert.equal(nextArgument, undefined);
});

test('csrfToken() creates the token lazily and returns the same value every time', () => {
  const req = createRequest({ method: 'GET' });
  const { res } = run(req);
  assert.equal(req.session[SESSION_KEY], undefined);

  const first = res.locals.csrfToken();
  assert.match(first, /^[0-9a-f]{64}$/);
  assert.equal(res.locals.csrfToken(), first);
  assert.equal(req.session[SESSION_KEY], first);
});
