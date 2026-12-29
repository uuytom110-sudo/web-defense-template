import test from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
if (!globalThis.crypto) globalThis.crypto = webcrypto

import { createMemoryDefenseStore, createRedisDefenseStore } from '../server/store.js'
import { cleanIp, ipKey, extractSubnet, isIpInCidrs, signEdge, verifyEdge } from '../server/primitives/net.js'
import { makeRateLimiter } from '../server/primitives/rateLimiter.js'
import { makeKeyring, makeSessions } from '../server/primitives/sessions.js'
import { STRICT_CSP, makeSecurityHeaders, makeCsrf, escapeHtml, jsonForScript, safeHref, sanitizeJsonDeep } from '../server/primitives/web.js'
import { createWebDefenseKit, classifyHoneypotCredential } from '../server/defenseKit.js'
import worker from '../edge/cloudflare-worker.js'
import { startMockRedisServer } from './helpers/mockRedisServer.js'

const VALID_ORIGIN = 'a9f8e7d6c5b4a39281716151413121110fedcba9876543210'
const VALID_KEYS = `k2:${'2'.repeat(64)},k1:${'1'.repeat(64)}`

test('P0: 生产态 fail-closed（缺失/弱占位符 ORIGIN_SECRET、缺失 SESSION_KEYS）', () => {
  const prev = process.env.NODE_ENV
  try {
    process.env.NODE_ENV = 'production'
    assert.throws(() => createWebDefenseKit({ originSecret: '', keyring: VALID_KEYS }), /ORIGIN_SECRET_REQUIRED/)
    assert.throws(() => createWebDefenseKit({ originSecret: 'short', keyring: VALID_KEYS }), /ORIGIN_SECRET_INVALID/)
    assert.throws(() => createWebDefenseKit({ originSecret: 'replace-with-prod-secret-0123456789abcdef', keyring: VALID_KEYS }), /ORIGIN_SECRET_INVALID/)
    assert.throws(() => createWebDefenseKit({ originSecret: VALID_ORIGIN, keyring: '' }), /SESSION_KEYS_REQUIRED/)
  } finally {
    process.env.NODE_ENV = prev
  }
})

test('P0: CIDR 代理白名单、/api/health 内网/容器网段隔离与零密钥上线路 X-Edge-Auth', () => {
  const kit = createWebDefenseKit({
    originSecret: VALID_ORIGIN,
    keyring: VALID_KEYS,
    requireEdge: true,
    trustedProxies: ['10.0.0.0/8']
  })
  const runGuard = ({ remoteAddress, url = '/api/data', method = 'GET', headers = {} }) => {
    let status = 200, body = null, passed = false
    const req = { socket: { remoteAddress }, url, path: url.split('?')[0], method, headers, get: k => headers[k.toLowerCase()] }
    const res = { status: c => { status = c; return res }, json: b => { body = b; return res } }
    kit.originGuard(req, res, () => { passed = true })
    return { status, body, passed, req }
  }

  assert.equal(runGuard({ remoteAddress: '203.0.113.5' }).status, 403)
  assert.equal(runGuard({ remoteAddress: '203.0.113.5', url: '/api/health' }).status, 403)
  assert.equal(runGuard({ remoteAddress: '127.0.0.1', url: '/api/health' }).passed, true)
  assert.equal(runGuard({ remoteAddress: '100.64.10.5', url: '/api/health' }).passed, true)

  const sig = signEdge(VALID_ORIGIN, { ip: '198.51.100.7', method: 'GET', url: '/api/data', host: 'app.example.com' })
  const headers = { 'x-edge-auth': sig, 'x-client-ip': '198.51.100.7', 'x-edge-host': 'app.example.com' }
  assert.equal(runGuard({ remoteAddress: '203.0.113.9', headers }).status, 403)

  const ok = runGuard({ remoteAddress: '10.2.3.4', headers })
  assert.equal(ok.passed, true)
  assert.equal(ok.req.clientIp, '198.51.100.7')
  assert.equal(ok.req.clientSubnet, 'v4:198.51.100.0/24')
  assert.equal(ok.req.edgeHost, 'app.example.com')

  assert.equal(verifyEdge([VALID_ORIGIN], { method: 'GET', url: '/api/other', headers }), null)
})

test('P0: Worker 防双斜杠 Host 覆盖、剥离伪造头并签发 X-Edge-Auth', async () => {
  const prevFetch = globalThis.fetch
  let capturedUrl = '', capturedHeaders = null
  globalThis.fetch = async (input, init) => {
    capturedUrl = typeof input === 'string' ? input : input.url
    capturedHeaders = Object.fromEntries(new Headers(init?.headers || input?.headers).entries())
    return new Response('ok', { status: 200 })
  }
  try {
    const req = new Request('https://edge.example.com//other-host.invalid/check?a=1', {
      method: 'POST',
      headers: {
        'cf-connecting-ip': '203.0.113.88',
        'x-forwarded-for': '1.2.3.4',
        'x-origin-secret': 'forged-plain',
        'x-edge-auth': 'forged',
        'content-type': 'application/json'
      },
      body: '{}'
    })
    const res = await worker.fetch(req, { ORIGIN_URL: 'https://origin.internal:8443', ORIGIN_SECRET: VALID_ORIGIN })
    assert.equal(res.status, 200)
    assert.equal(new URL(capturedUrl).origin, 'https://origin.internal:8443')
    assert.equal(capturedHeaders['x-forwarded-for'], undefined)
    assert.equal(capturedHeaders['x-origin-secret'], undefined)
    assert.ok(capturedHeaders['x-edge-auth'].startsWith('v1.'))
    assert.equal(capturedHeaders['x-client-ip'], '203.0.113.88')
  } finally {
    globalThis.fetch = prevFetch
  }
})

test('P1: IPv4 /32+/24、十六进制映射 IPv6 与 IPv6 /64+/48 规范化', () => {
  assert.equal(cleanIp('::ffff:192.0.2.45'), '192.0.2.45')
  assert.equal(cleanIp('0000:0000:0000:0000:0000:ffff:c000:022d'), '192.0.2.45')
  assert.equal(cleanIp('[2001:DB8::1]:8443'), '2001:db8::1')
  assert.equal(ipKey('2001:db8:abcd:1234::9999'), '2001:db8:abcd:1234::/64')
  assert.equal(extractSubnet('2001:db8:abcd:1234::9999'), 'v6:2001:db8:abcd::/48')
  assert.equal(isIpInCidrs('10.20.30.40', ['10.0.0.0/8']), true)
  assert.equal(isIpInCidrs('192.168.1.1', ['10.0.0.0/8']), false)
})

test('P1: Store 8 原语 50x 并发原子性（Memory + TCP Redis）与 PINNED 淘汰保护', async () => {
  const mock = await startMockRedisServer()
  const redisStore = createRedisDefenseStore(mock.url, { prefix: 'ut:' })
  const stores = [
    createMemoryDefenseStore({ maxKeys: 10 }),
    redisStore
  ]
  try {
    for (const store of stores) {
      const nx = await Promise.all(Array.from({ length: 50 }, (_, i) => store.setNx('nx:race', i, 10)))
      assert.equal(nx.filter(Boolean).length, 1, `${store.kind} setNx`)

      await store.set('take:race', { ok: true }, 10)
      const taken = await Promise.all(Array.from({ length: 50 }, () => store.take('take:race')))
      assert.equal(taken.filter(Boolean).length, 1, `${store.kind} take`)

      const admitted = await Promise.all(Array.from({ length: 50 }, (_, i) => store.admit('hs:ip1', `m${i}`, 4, 10)))
      assert.equal(admitted.filter(Boolean).length, 4, `${store.kind} admit`)
      const firstIdx = admitted.findIndex(Boolean)
      await store.release('hs:ip1', `m${firstIdx}`)
      assert.equal(await store.admit('hs:ip1', 'm_extra', 4, 10), true, `${store.kind} admit after release`)

      const counts = await Promise.all(Array.from({ length: 50 }, () => store.incr('cnt:race', 10, 1)))
      assert.equal(Math.max(...counts), 50, `${store.kind} incr`)
    }

    const mem = createMemoryDefenseStore({ maxKeys: 10 })
    await mem.set('lock:actor1', 1, 60)
    await mem.set('sess:user1', { sub: 'u1' }, 60)
    for (let i = 0; i < 30; i++) await mem.set(`rl:noise:${i}`, i, 60)
    assert.equal(await mem.get('lock:actor1'), 1)
    assert.deepEqual(await mem.get('sess:user1'), { sub: 'u1' })
  } finally {
    await redisStore.close()
    await mock.close()
  }
})

test('P1: O(1) 双窗加权由窄到宽短路限流与分级蜜罐隔离', async () => {
  const store = createMemoryDefenseStore()
  const limiter = makeRateLimiter({ store })
  const mw = limiter.middleware({ perIp: { limit: 2, windowSec: 60 }, global: { limit: 5, windowSec: 60 } })
  const invoke = ip => new Promise(resolve => {
    let status = 200
    const res = { setHeader: () => {}, status: c => { status = c; return res }, json: () => resolve(status) }
    mw({ clientIp: ip, path: '/api/x' }, res, () => resolve(200))
  })

  let burstOk = 0
  for (let i = 0; i < 10; i++) if ((await invoke('198.51.100.1')) === 200) burstOk++
  assert.equal(burstOk, 2)
  assert.equal(await invoke('203.0.113.10'), 200)
  assert.equal(await invoke('203.0.113.11'), 200)

  // 分级蜜罐：DEMO-2026 仅单 IP 冷却且不抬升子网失败计数，ADMIN-8888 抬升子网警戒 +4
  const demoTrap = classifyHoneypotCredential('DEMO-2026')
  assert.equal(demoTrap.matched, true)
  assert.equal(demoTrap.subnetWeight, 0)
  await limiter.ban('loginfail:198.51.100.20', { ip: '198.51.100.20', sec: demoTrap.banSec, subnetWeight: demoTrap.subnetWeight })
  assert.equal((await limiter.signals('loginfail:198.51.100.20', '198.51.100.20')).subnetFails, 0)

  const highTrap = classifyHoneypotCredential('ADMIN-8888')
  assert.equal(highTrap.subnetWeight, 4)
  await limiter.ban('loginfail:198.51.100.21', { ip: '198.51.100.21', sec: highTrap.banSec, subnetWeight: highTrap.subnetWeight })
  assert.equal((await limiter.signals('loginfail:198.51.100.21', '198.51.100.21')).subnetFails, 4)
})

test('P2: 只读会话、并发刷新复用检测、密钥轮换与 validateSubject 状态复核', async () => {
  const store = createMemoryDefenseStore()
  const ringOld = makeKeyring(`k1:${'1'.repeat(64)}`)
  const ringNew = makeKeyring(`k2:${'2'.repeat(64)},k1:${'1'.repeat(64)}`)
  let subjectEnabled = true

  const sOld = makeSessions({ store, keyring: ringOld, accessTtl: 60, refreshTtl: 300 })
  const sNew = makeSessions({
    store,
    keyring: ringNew,
    accessTtl: 60,
    refreshTtl: 300,
    validateSubject: async sub => sub === 'alice' && subjectEnabled
  })

  const issued = await sOld.issue('alice')
  assert.equal((await sNew.authenticate(issued.accessToken)).sub, 'alice')

  const rotated = await sNew.refresh(issued.refreshToken)
  assert.ok(rotated?.accessToken)
  assert.equal((await sNew.authenticate(rotated.accessToken)).sub, 'alice')

  // 重放旧 refreshToken 触发复用检测并整条会话吊销
  assert.equal(await sNew.refresh(issued.refreshToken), null)
  assert.equal(await sNew.authenticate(rotated.accessToken), null)

  // 业务凭证被禁用后，refresh 立即拒绝并吊销会话
  const issued2 = await sNew.issue('alice')
  subjectEnabled = false
  assert.equal(await sNew.refresh(issued2.refreshToken), null)
  assert.equal(await sNew.authenticate(issued2.accessToken), null)
})

test('P2: 严格 Nonce CSP、会话绑定 CSRF、输出编码与原型链污染清洗', () => {
  assert.equal(/unsafe-inline|unsafe-eval/i.test(STRICT_CSP), false)
  const headers = {}
  const res = { locals: {}, setHeader: (k, v) => { headers[k.toLowerCase()] = v }, removeHeader: () => {} }
  makeSecurityHeaders()({ headers: {} }, res, () => {})
  assert.ok(res.locals.cspNonce.length >= 16)
  assert.ok(headers['content-security-policy'].includes(`'nonce-${res.locals.cspNonce}'`))

  const ring = makeKeyring(VALID_KEYS)
  const { issueCsrfToken, requireCsrf } = makeCsrf({ keyring: ring })
  const mw = requireCsrf('x-admin-action', { sessionId: req => req.auth?.sid })
  const token = issueCsrfToken('sid-123')
  let passed = false, status = 200
  const reqOk = { method: 'POST', auth: { sid: 'sid-123' }, headers: { 'x-admin-action': '1', 'x-csrf-token': token }, get: k => reqOk.headers[k.toLowerCase()] }
  mw(reqOk, { status: c => ({ json: () => { status = c } }) }, () => { passed = true })
  assert.equal(passed, true)

  passed = false
  const reqBad = { method: 'POST', auth: { sid: 'sid-999' }, headers: { 'x-admin-action': '1', 'x-csrf-token': token }, get: k => reqBad.headers[k.toLowerCase()] }
  mw(reqBad, { status: c => ({ json: () => { status = c } }) }, () => { passed = true })
  assert.equal(passed, false)
  assert.equal(status, 403)

  assert.equal(escapeHtml('<b>"tag"</b>'), '&lt;b&gt;&quot;tag&quot;&lt;/b&gt;')
  assert.equal(jsonForScript('</script>').includes('</script>'), false)
  assert.equal(safeHref('data:text/plain,1'), '#')
  assert.equal(safeHref('https://example.com/a'), 'https://example.com/a')
  const rawObj = JSON.parse('{"ok":1,"__proto__":{" polluted ":true},"nested":{"constructor":{"x":1},"val":"hi"}}')
  const clean = sanitizeJsonDeep(rawObj)
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false)
  assert.equal(Object.prototype.hasOwnProperty.call(clean.nested, 'constructor'), false)
  assert.equal(clean.nested.val, 'hi')
})
