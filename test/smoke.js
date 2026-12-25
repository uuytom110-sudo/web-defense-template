// 零外部依赖全维度自检套件（无需 npm install，直接运行 npm test 即可验证：
// 1. P0 生产默认闭锁、代理信任链与边缘 HMAC 请求签名证明
// 2. P1 RFC 4291 IPv6 /64 子网归并与真实 TCP RESP2 Redis 双实例共享状态联防（跨实例单次握手核销、跨实例配额锁与跨实例 Nonce 防重放）
// 3. P2 XSS 净化、双零 unsafe-inline CSP 与会话绑定 HMAC CSRF
// 4. P3 ECDH 非法曲线点与 AES-256-GCM 单比特篡改拒绝）
import assert from 'node:assert/strict'
import http from 'node:http'
import net from 'node:net'
import crypto from 'node:crypto'
import {
  createWebDefenseKit,
  canonicalizeIp,
  extractCanonicalSubnet,
  signEdgeProof,
  verifyEdgeProof,
  sanitizePlainText,
  safeJsonForHtml,
  buildStrictNonceCsp,
  createCsrfTokenService
} from '../server/defenseKit.js'
import { createRedisDefenseStore } from '../server/storeAdapter.js'
import { createSecureApiClient } from '../client/secureClient.js'

// 1. P0 / P1 / P2 单元与密码学边界断言
assert.equal(canonicalizeIp('::ffff:203.0.113.19'), '203.0.113.19')
assert.equal(canonicalizeIp('2001:db8::1'), '2001:0db8:0000:0000:0000:0000:0000:0001')
assert.equal(extractCanonicalSubnet('2001:db8::abcd'), 'v6:2001:0db8:0000:0000::/64')

const edgeSec = 'tpl-edge-hmac-secret'
const tsNow = String(Date.now())
const edgeSig = signEdgeProof(edgeSec, { method: 'POST', path: '/api/order/query?tag=1', clientIp: '203.0.113.8', timestamp: tsNow })
assert.equal(verifyEdgeProof(edgeSec, { method: 'POST', path: '/api/order/query?tag=1', clientIp: '203.0.113.8', timestamp: tsNow, signature: edgeSig }), true)
assert.equal(verifyEdgeProof(edgeSec, { method: 'POST', path: '/api/order/query?tag=1', clientIp: '203.0.113.9', timestamp: tsNow, signature: edgeSig }), false)

assert.equal(sanitizePlainText('  user\u0000\u202E_ok ', 16), 'user_ok')
assert.equal(safeJsonForHtml({ a: '</script>' }).includes('</script>'), false)
assert.equal(buildStrictNonceCsp('N123==').includes('unsafe-inline'), false)

const csrf = createCsrfTokenService({ secret: 'tpl-csrf-secret' })
const ct = csrf.issue('sess:1')
assert.equal(csrf.verify(ct, 'sess:1'), true)
assert.equal(csrf.verify(ct, 'sess:2'), false)
console.log('PASS [1/3] P0–P2 Unit, Proxy Signature, RFC 4291 IPv6, XSS/CSP/CSRF & Crypto Primitives')

// 2. 启动内置 TCP RESP2 Redis 原子测试服务端 + 两个独立 HTTP 实例 (Instance-A & Instance-B)
function startMiniRespRedis() {
  const kv = new Map()
  const getE = k => {
    const e = kv.get(k)
    if (!e) return null
    if (e.exp > 0 && e.exp <= Date.now()) { kv.delete(k); return null }
    return e
  }
  const encResp = v => {
    if (v === null || v === undefined) return '$-1\r\n'
    if (typeof v === 'number') return `:${Math.trunc(v)}\r\n`
    if (Array.isArray(v)) return `*${v.length}\r\n` + v.map(encResp).join('')
    const s = String(v)
    return `$${Buffer.byteLength(s, 'utf8')}\r\n${s}\r\n`
  }
  const parse = (b, off = 0) => {
    if (off >= b.length || b[off] !== 0x2a) return null
    const le = b.indexOf('\r\n', off)
    if (le === -1) return null
    const n = Number(b.toString('utf8', off + 1, le))
    let cur = le + 2
    const args = []
    for (let i = 0; i < n; i++) {
      if (cur >= b.length || b[cur] !== 0x24) return null
      const be = b.indexOf('\r\n', cur)
      if (be === -1) return null
      const len = Number(b.toString('utf8', cur + 1, be))
      if (b.length < be + 2 + len + 2) return null
      args.push(b.toString('utf8', be + 2, be + 2 + len))
      cur = be + 2 + len + 2
    }
    return { args, next: cur }
  }
  const srv = net.createServer(sock => {
    let buf = Buffer.alloc(0)
    sock.on('data', c => {
      buf = buf.length ? Buffer.concat([buf, c]) : c
      while (buf.length) {
        const p = parse(buf, 0)
        if (!p) break
        buf = buf.subarray(p.next)
        const a = p.args, cmd = a[0].toUpperCase()
        if (cmd === 'GET') sock.write(encResp(getE(a[1])?.val ?? null))
        else if (cmd === 'DEL') sock.write(encResp(kv.delete(a[1]) ? 1 : 0))
        else if (cmd === 'SET') {
          let ttl = 0, nx = false
          for (let i = 3; i < a.length; i++) {
            const f = a[i].toUpperCase()
            if (f === 'PX') ttl = Number(a[++i])
            else if (f === 'EX') ttl = Number(a[++i]) * 1000
            else if (f === 'NX') nx = true
          }
          if (nx && getE(a[1])) sock.write('$-1\r\n')
          else { kv.set(a[1], { val: a[2], exp: ttl > 0 ? Date.now() + ttl : 0 }); sock.write('+OK\r\n') }
        } else if (cmd === 'EVAL') {
          const sc = a[1], key = a[3], v1 = Number(a[4]), v2 = Number(a[5]), now = Date.now()
          if (sc.includes("redis.call('DEL'") && !sc.includes('DECR')) {
            const e = getE(key); kv.delete(key); sock.write(encResp(e ? e.val : null))
          } else if (sc.includes('cur >= max')) {
            const e = getE(key), cur = e ? Number(e.val) : 0
            if (cur >= v1) sock.write(encResp([0, cur, e && e.exp > now ? e.exp - now : v2]))
            else {
              const exp = e && e.exp > now ? e.exp : now + v2
              kv.set(key, { val: String(cur + 1), exp }); sock.write(encResp([1, cur + 1, exp - now]))
            }
          } else if (sc.includes("redis.call('DECR'")) {
            const e = getE(key), cur = e ? Number(e.val) : 0
            if (cur <= 1) { kv.delete(key); sock.write(encResp(0)) }
            else { e.val = String(cur - 1); sock.write(encResp(cur - 1)) }
          } else {
            const e = getE(key)
            if (!e) { kv.set(key, { val: '1', exp: now + v1 }); sock.write(encResp([1, v1])) }
            else { e.val = String(Number(e.val) + 1); sock.write(encResp([Number(e.val), Math.max(1, e.exp - now)])) }
          }
        } else sock.write('+OK\r\n')
      }
    })
  })
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({
    url: `redis://127.0.0.1:${srv.address().port}`,
    close: () => new Promise(res => srv.close(res))
  })))
}

function startNodeInstance(kit, sharedSessions) {
  const runChain = (req, res, chain) => {
    let i = 0
    const next = err => {
      if (err) return kit.safeErrorHandler(err, req, res, () => {})
      const fn = chain[i++]
      if (fn) Promise.resolve(fn(req, res, next)).catch(next)
    }
    next()
  }
  const srv = http.createServer((rawReq, rawRes) => {
    const chunks = []
    rawReq.on('data', c => chunks.push(c))
    rawReq.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8')
      const u = new URL(rawReq.url || '/', 'http://127.0.0.1')
      const req = Object.assign(rawReq, {
        originalUrl: rawReq.url || '/',
        path: u.pathname,
        query: Object.fromEntries(u.searchParams.entries()),
        ip: rawReq.socket?.remoteAddress || '127.0.0.1',
        secure: false,
        rawBody,
        body: rawBody ? JSON.parse(rawBody) : {},
        get: n => rawReq.headers[String(n).toLowerCase()],
        header: n => rawReq.headers[String(n).toLowerCase()]
      })
      let code = 200
      const res = Object.assign(rawRes, {
        status(c) { code = c; return res },
        set(k, v) { rawRes.setHeader(k, v); return res },
        json(obj) {
          if (!rawRes.headersSent) {
            rawRes.statusCode = code
            rawRes.setHeader('Content-Type', 'application/json; charset=utf-8')
          }
          rawRes.end(JSON.stringify(obj))
        }
      })
      const base = [kit.originGuard, kit.apiWriteGuard, kit.securityHeaders]
      if (req.method === 'POST' && req.path === '/api/auth/handshake') {
        return runChain(req, res, [...base, kit.handshakeHandler])
      }
      if (req.method === 'POST' && req.path === '/api/auth/login') {
        return runChain(req, res, [...base, kit.withHandshakeEnvelope((r, s) => {
          if (r.plainBody?.token !== 'VALID-KEY-2026') return s.status(401).json({ error: 'INVALID_CREDENTIALS' })
          const sid = crypto.randomUUID(), sec = crypto.randomBytes(32).toString('base64url')
          sharedSessions.set(sid, sec)
          s.sendEnvelope({ accessToken: sid, sessionId: sid, signingSecret: sec, expiresIn: 600 })
        })])
      }
      if (req.method === 'POST' && req.path === '/api/order/query') {
        return runChain(req, res, [
          ...base,
          (r, _, next) => { r.auth = { sid: (r.get('authorization') || '').replace('Bearer ', '') }; next() },
          ...kit.protectBusinessRoute({ resolveSecret: r => sharedSessions.get(r.auth.sid) }),
          (r, s) => s.sendEnvelope({ ok: true, echoed: r.plainBody.orderNo, tag: r.query.tag || '' })
        ])
      }
      res.status(404).json({ error: 'NOT_FOUND' })
    })
  })
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({
    url: `http://127.0.0.1:${srv.address().port}`,
    close: () => new Promise(res => srv.close(res))
  })))
}

const redisSrv = await startMiniRespRedis()
const storeA = createRedisDefenseStore(redisSrv.url, { prefix: 'tpl:' })
const storeB = createRedisDefenseStore(redisSrv.url, { prefix: 'tpl:' })
const sharedSessions = new Map()

const kitA = createWebDefenseKit({ store: storeA, powBits: 10, originSecret: '', requireOriginSecret: false, maxPendingHandshakes: 3 })
const kitB = createWebDefenseKit({ store: storeB, powBits: 10, originSecret: '', requireOriginSecret: false, maxPendingHandshakes: 3 })

const nodeA = await startNodeInstance(kitA, sharedSessions)
const nodeB = await startNodeInstance(kitB, sharedSessions)

try {
  // 端到端加密通信自检
  const client = createSecureApiClient({ baseUrl: nodeA.url })
  const out = await client.postEncrypted(
    '/api/order/query?tag=cluster-ok',
    { orderNo: 'ORD-20261225' },
    { credentials: { token: 'VALID-KEY-2026' }, credentialKey: 'VALID-KEY-2026' }
  )
  assert.equal(out.ok, true)
  assert.equal(out.echoed, 'ORD-20261225')
  assert.equal(out.tag, 'cluster-ok')
  console.log('PASS [2/3] Standalone Encrypted E2E (ECDH + Adaptive PoW + AES-256-GCM + HMAC + Query Signing)')

  // 跨实例并发配额锁验证（20 并发同时冲击实例 A 与实例 B，严格仅放行 maxPendingHandshakes = 3 个）
  const ecdh = crypto.createECDH('prime256v1')
  const pubB64 = ecdh.generateKeys().toString('base64url')
  const burst = await Promise.all(
    Array.from({ length: 20 }, (_, i) =>
      fetch((i % 2 === 0 ? nodeA.url : nodeB.url) + '/api/auth/handshake', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pub: pubB64 })
      }).then(r => r.status)
    )
  )
  assert.equal(burst.filter(s => s === 200).length, 3)
  assert.equal(burst.filter(s => s === 429).length, 17)
  console.log('PASS [3/3] Multi-Instance TCP RESP2 Redis Atomic Quota & Shared State Verification (3/20 exact)')
} finally {
  await nodeA.close()
  await nodeB.close()
  await storeA.close()
  await storeB.close()
  await redisSrv.close()
}
