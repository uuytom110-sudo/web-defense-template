// 零外部依赖端到端自检套件（无需 npm install，直接运行 node test/smoke.js 即可验证全套加密握手、PoW、签名与防绕过中间件）
import http from 'node:http'
import crypto from 'node:crypto'
import { createWebDefenseKit } from '../server/defenseKit.js'
import { createSecureApiClient } from '../client/secureClient.js'

const kit = createWebDefenseKit({
  powBits: 11,
  originSecret: '',
  requireOriginSecret: false,
  enforceEncrypted: true
})

const sessions = new Map()

function runMiddlewareChain(req, res, chain) {
  let idx = 0
  function next(err) {
    if (err) return kit.safeErrorHandler(err, req, res, () => {})
    const fn = chain[idx++]
    if (!fn) return
    try {
      Promise.resolve(fn(req, res, next)).catch(next)
    } catch (e) {
      next(e)
    }
  }
  next()
}

const server = http.createServer((rawReq, rawRes) => {
  const chunks = []
  rawReq.on('data', c => chunks.push(c))
  rawReq.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf8')
    const urlObj = new URL(rawReq.url || '/', 'http://127.0.0.1')

    const req = Object.assign(rawReq, {
      originalUrl: rawReq.url || '/',
      path: urlObj.pathname,
      query: Object.fromEntries(urlObj.searchParams.entries()),
      ip: rawReq.socket?.remoteAddress || '127.0.0.1',
      secure: false,
      rawBody,
      body: rawBody ? JSON.parse(rawBody) : {},
      get: name => rawReq.headers[String(name).toLowerCase()],
      header: name => rawReq.headers[String(name).toLowerCase()]
    })

    let statusCode = 200
    const res = Object.assign(rawRes, {
      status(code) { statusCode = code; return res },
      set(k, v) { rawRes.setHeader(k, v); return res },
      json(obj) {
        if (!rawRes.headersSent) {
          rawRes.statusCode = statusCode
          rawRes.setHeader('Content-Type', 'application/json; charset=utf-8')
        }
        rawRes.end(JSON.stringify(obj))
      }
    })

    const baseChain = [kit.originGuard, kit.apiWriteGuard, kit.securityHeaders]

    if (req.method === 'POST' && req.path === '/api/auth/handshake') {
      return runMiddlewareChain(req, res, [...baseChain, kit.handshakeHandler])
    }
    if (req.method === 'POST' && req.path === '/api/auth/login') {
      return runMiddlewareChain(req, res, [
        ...baseChain,
        kit.withHandshakeEnvelope((r, s) => {
          if (r.plainBody?.token !== 'VALID-KEY-2026') {
            return s.status(401).json({ error: 'INVALID_CREDENTIALS' })
          }
          const sid = crypto.randomUUID()
          const secret = crypto.randomBytes(32).toString('base64url')
          sessions.set(sid, secret)
          s.sendEnvelope({ accessToken: sid, sessionId: sid, signingSecret: secret, expiresIn: 600 })
        })
      ])
    }
    if (req.method === 'POST' && req.path === '/api/order/query') {
      return runMiddlewareChain(req, res, [
        ...baseChain,
        (r, _, next) => {
          r.auth = { sid: (r.get('authorization') || '').replace('Bearer ', '') }
          next()
        },
        ...kit.protectBusinessRoute({ resolveSecret: r => sessions.get(r.auth.sid) }),
        (r, s) => s.sendEnvelope({ ok: true, echoed: r.plainBody.orderNo, tag: r.query.tag || '' })
      ])
    }
    res.status(404).json({ error: 'NOT_FOUND' })
  })
})

await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const baseUrl = `http://127.0.0.1:${server.address().port}`

try {
  const client = createSecureApiClient({ baseUrl })
  const out = await client.postEncrypted(
    '/api/order/query?tag=verified',
    { orderNo: 'ORD-20261225' },
    { credentials: { token: 'VALID-KEY-2026' }, credentialKey: 'VALID-KEY-2026' }
  )
  if (!out.ok || out.echoed !== 'ORD-20261225' || out.tag !== 'verified') {
    throw new Error('Unexpected decrypted response: ' + JSON.stringify(out))
  }
  console.log('PASS web-defense-template standalone E2E (ECDH + Adaptive PoW + AES-256-GCM + HMAC + Query Signing)')
} finally {
  server.close()
}
