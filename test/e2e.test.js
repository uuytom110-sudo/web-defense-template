import test from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
if (!globalThis.crypto) globalThis.crypto = webcrypto

import { createRedisDefenseStore } from '../server/store.js'
import { createWebDefenseKit, ipKey } from '../server/defenseKit.js'
import { createSecureApiClient } from '../client/secureClient.js'
import worker from '../edge/cloudflare-worker.js'
import { startMockRedisServer } from './helpers/mockRedisServer.js'
import { createMiniApp, miniExpress } from './helpers/httpApp.js'

const ORIGIN_SECRET = '9f8e7d6c5b4a39281716151413121110fedcba9876543210'
const SESSION_KEYS = `k2:${'a'.repeat(64)},k1:${'b'.repeat(64)}`

async function startNodeInstance(redisUrl, name) {
  const store = createRedisDefenseStore(redisUrl, { prefix: 'e2e:' })
  const defense = createWebDefenseKit({
    store,
    originSecret: ORIGIN_SECRET,
    keyring: SESSION_KEYS,
    requireEdge: true,
    trustedProxies: ['127.0.0.1/32'],
    powBits: 4,
    maxPendingHandshakes: 4
  })

  const app = createMiniApp()
  defense.mount(app, miniExpress, {
    authenticate: async token => (token === 'valid-pass' ? 'user-alice' : null)
  })
  app.get('/api/health', (req, res) => res.json({ status: 'ok', node: name }))
  app.post('/api/echo', ...defense.protectBusinessRoute(), (req, res) => {
    res.sendEnvelope({ node: name, sub: req.auth.sub, body: req.plainBody })
  })
  app.use(defense.safeErrorHandler)

  const server = await app.listen(0, '127.0.0.1')
  const { port } = server.address()
  return {
    url: `http://127.0.0.1:${port}`,
    defense,
    close: async () => {
      await new Promise(r => server.close(r))
      await store.close()
    }
  }
}

test('P3 E2E: 真实 Client → 真实 Worker → 双独立实例共享 Redis 全链路、单飞刷新、Base64 变形防重放与并发压测', async () => {
  const mockRedis = await startMockRedisServer()
  const nodeA = await startNodeInstance(mockRedis.url, 'node-A')
  const nodeB = await startNodeInstance(mockRedis.url, 'node-B')

  let rr = 0
  let loginCalls = 0
  let refreshCalls = 0
  let beforeForward = null
  const captured = []
  const backends = [nodeA.url, nodeB.url]
  const makeEdgeFetch = (clientIp = '203.0.113.50') => async (input, init = {}) => {
    const target = backends[rr++ % backends.length]
    const url = input.startsWith('http') ? input : `https://edge.local${input}`
    if (url.includes('/api/auth/login')) loginCalls++
    if (url.includes('/api/auth/refresh')) refreshCalls++
    const headers = new Headers(init.headers || {})
    headers.set('cf-connecting-ip', clientIp)
    headers.set('user-agent', 'Mozilla/5.0')
    if (beforeForward) await beforeForward(new URL(url).pathname)
    captured.push({ url, method: init.method || 'GET', headers: new Headers(headers), body: init.body })
    const req = new Request(url, { method: init.method || 'GET', headers, body: init.body })
    return worker.fetch(req, { ORIGIN_URL: target, ORIGIN_SECRET })
  }

  try {
    // 1. 源站直连防护：绕过 Worker 直连 nodeA /api/echo 必返 403，内网 /api/health 放行
    const directRes = await fetch(`${nodeA.url}/api/echo`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    assert.equal(directRes.status, 403)
    const healthRes = await fetch(`${nodeA.url}/api/health`)
    assert.equal(healthRes.status, 200)

    // 2. 单飞登录（6x 并发业务调用只触发 1 次登录）+ 跨双实例轮询业务调用
    const edgeFetch = makeEdgeFetch('203.0.113.50')
    const opts = { credentials: { token: 'valid-pass' }, credentialKey: 'valid-pass' }
    const client = createSecureApiClient({ baseUrl: '', fetchImpl: edgeFetch })
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) => client.postEncrypted('/api/echo', { seq: i }, opts))
    )
    assert.equal(loginCalls, 1, '6x 并发请求应由单飞锁合并为 1 次登录')
    assert.equal(new Set(results.map(r => r.node)).size, 2, '跨双实例共享 Redis 会话成功')
    assert.equal(results[0].sub, 'user-alice')

    // 3. 时钟拨快触发 AccessToken 过期：并发业务请求应由单飞锁合并为 1 次 Refresh，不重复登录
    const realNow = Date.now
    Date.now = () => realNow() + 650_000
    try {
      const refreshed = await Promise.all([10, 11].map(seq => client.postEncrypted('/api/echo', { seq }, opts)))
      assert.deepEqual(refreshed.map(r => r.body.seq), [10, 11])
      assert.equal(refreshCalls, 1, '并发过期请求只触发 1 次刷新')
      assert.equal(loginCalls, 1, '刷新成功不重新登录')
    } finally {
      Date.now = realNow
    }

    // 4. 纯 AEAD 篡改与 Base64 IV 变形重放拦截
    await client.postEncrypted('/api/echo', { seq: 12 }, opts)
    const lastEcho = [...captured].reverse().find(c => c.url.endsWith('/api/echo'))
    const rawEnv = JSON.parse(lastEcho.body)
    const replaySame = await edgeFetch('/api/echo', { method: 'POST', headers: lastEcho.headers, body: lastEcho.body })
    assert.equal((await replaySame.json()).error, 'REPLAYED_REQUEST')

    const replayPaddedIv = await edgeFetch('/api/echo', {
      method: 'POST',
      headers: lastEcho.headers,
      body: JSON.stringify({ ...rawEnv, iv: rawEnv.iv + '=' })
    })
    assert.equal((await replayPaddedIv.json()).error, 'REPLAYED_REQUEST', 'Base64 变形 IV 仍被规范化拦截为重放')

    const tamperedQuery = await edgeFetch('/api/echo?extra=1', { method: 'POST', headers: lastEcho.headers, body: lastEcho.body })
    assert.equal((await tamperedQuery.json()).error, 'BAD_ENCRYPTED_PAYLOAD')

    // 5. 跨实例登出即时吊销
    const logoutRes = await client.postEncrypted('/api/auth/logout', {})
    assert.equal(logoutRes.ok, true)
    await assert.rejects(() => client.postEncrypted('/api/echo', { after: 'logout' }), /SESSION_EXPIRED/)

    // 6. 预取握手后发生封禁：登录阶段二次复查锁定，禁止预取握手绕过封禁
    const prelockIp = '198.51.100.66'
    beforeForward = async pathname => {
      if (pathname === '/api/auth/login') {
        await nodeA.defense.limiter.ban(`loginfail:${ipKey(prelockIp)}`, { ip: prelockIp })
      }
    }
    const prelockClient = createSecureApiClient({ baseUrl: '', fetchImpl: makeEdgeFetch(prelockIp) })
    await assert.rejects(() => prelockClient.login({ token: 'valid-pass' }), /RATE_LIMITED/)
    beforeForward = null

    // 7. 40x 并发跨双实例握手配额压测：同一 IP 精确只放行 4 个待消费握手（0 超发）
    const pub = Buffer.from(await globalThis.crypto.subtle.exportKey(
      'raw',
      (await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey
    )).toString('base64url')
    const floodFetch = makeEdgeFetch('198.51.100.77')
    const hsResponses = await Promise.all(
      Array.from({ length: 40 }, () => floodFetch('/api/auth/handshake', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ pub })
      }))
    )
    const okCount = hsResponses.filter(r => r.status === 200).length
    assert.equal(okCount, 4, `期望恰好 4 个握手准入，实际 ${okCount}`)

    // 8. 高置信度蜜罐凭证触发即时封禁，后续合法凭证在锁定窗口内也被拦截
    const trapClient = createSecureApiClient({ baseUrl: '', fetchImpl: makeEdgeFetch('198.51.100.99') })
    await assert.rejects(() => trapClient.login({ token: 'ADMIN-8888' }), /RATE_LIMITED/)
    await assert.rejects(() => trapClient.login({ token: 'valid-pass' }), /RATE_LIMITED/)
  } finally {
    await nodeA.close()
    await nodeB.close()
    await mockRedis.close()
  }
})
