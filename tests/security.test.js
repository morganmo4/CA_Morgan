const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const app = require('../server');

let server;
let baseUrl;

before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
  });
});

after(() => {
  server.close();
});

// get a session cookie
async function loginAs(username, password) {
  const res = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username, password }),
    redirect: 'manual',
  });
  const setCookie = res.headers.get('set-cookie');
  return setCookie ? setCookie.split(';')[0] : '';
}

describe('Custom Security & Authorisation Tests', () => {
  it('Test 1 (Broken Access Control): non-admin user is denied access to /admin/users', async () => {
    const userCookie = await loginAs('jdoe', 'password1');
    assert.ok(userCookie, 'Expected session cookie on valid user login');

    const res = await fetch(`${baseUrl}/admin/users`, {
      headers: { Cookie: userCookie },
      redirect: 'manual',
    });

    assert.equal(res.status, 403, 'Non-admin user must receive 403 Forbidden on /admin/users');
  });

  it('Test 2 (Unauthenticated Write): anonymous request cannot create a claim via POST /claim/new', async () => {
    const res = await fetch(`${baseUrl}/claim/new`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        merchant: 'Attacker Corp',
        amount: '9999',
        note: 'Unauthenticated claim',
      }),
      redirect: 'manual',
    });

    assert.ok(
      res.status === 401 || res.status === 302,
      `Expected 401 or redirect to /login, got ${res.status}`
    );
    if (res.status === 302) {
      assert.equal(res.headers.get('location'), '/login');
    }
  });
});

