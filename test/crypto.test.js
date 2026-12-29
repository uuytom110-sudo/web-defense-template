import test from 'node:test'
import assert from 'node:assert/strict'
import crypto, { webcrypto } from 'node:crypto'
if (!globalThis.crypto) globalThis.crypto = webcrypto

import { createMemoryDefenseStore } from '../server/store.js'
import { makeHandshake, openChannel, verifyPow } from '../server/primitives/envelope.js'
import { solvePowStamp } from '../client/utils/powSolver.js'

const b64u = buf => Buffer.from(buf).toString('base64url')
const unb64u = s => new Uint8Array(Buffer.from(s, 'base64url'))

test('P3 Crypto: WebCrypto 客户端 ↔ Node 服务端 ECDH+HKDF+纯 AEAD 双向互操作与防篡改', async () => {
  const store = createMemoryDefenseStore()
  const hs = makeHandshake({ store, maxPending: 4 })

  // 非法曲线公钥必须在写入存储配额前直接返回 400 BAD_HANDSHAKE（0 配额损耗）
  const badPoint = Buffer.alloc(65, 0)
  badPoint[0] = 4
  for (let i = 0; i < 10; i++) {
    const badRes = await hs.create(b64u(badPoint), { ip: '203.0.113.2', ua: 'TestAgent/1.0', bits: 4 })
    assert.equal(badRes.status, 400)
  }

  const kp = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const clientPubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', kp.publicKey))
  const created = await hs.create(b64u(clientPubRaw), { ip: '203.0.113.2', ua: 'TestAgent/1.0', bits: 8 })
  assert.ok(created.hid && created.srvPub && created.powSalt)

  const powNonce = await solvePowStamp(created.powSalt, created.hid, created.powBits)
  assert.equal(verifyPow(created.powSalt, created.hid, powNonce, created.powBits), true)

  const srvPubRaw = unb64u(created.srvPub)
  const serverPubKey = await globalThis.crypto.subtle.importKey('raw', srvPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const sharedBits = await globalThis.crypto.subtle.deriveBits({ name: 'ECDH', public: serverPubKey }, kp.privateKey, 256)
  const transcript = new Uint8Array(clientPubRaw.length + srvPubRaw.length)
  transcript.set(clientPubRaw, 0)
  transcript.set(srvPubRaw, clientPubRaw.length)
  const hkdfSalt = await globalThis.crypto.subtle.digest('SHA-256', transcript)

  const hkdfBase = await globalThis.crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey'])
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: new TextEncoder().encode(`matrix-envelope-hs-v1${created.hid}`) },
    hkdfBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  )

  const aad = `POST\n/api/auth/login\n${created.hid}`
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`REQ\n${aad}`) },
    aesKey, new TextEncoder().encode(JSON.stringify({ token: 'secret-123' }))
  ))
  const envelope = { iv: b64u(iv), e: b64u(ct) }

  const consumed = await hs.consume(created.hid, { ip: '203.0.113.2', ua: 'TestAgent/1.0', pow: powNonce })
  assert.ok(consumed.key)
  assert.equal((await hs.consume(created.hid, { ip: '203.0.113.2', ua: 'TestAgent/1.0', pow: powNonce })).error, 'HANDSHAKE_EXPIRED')

  assert.equal(openChannel(consumed.key, { method: 'POST', originalUrl: '/api/auth/other', body: envelope }, created.hid), null)

  const tamperedCt = Buffer.from(ct)
  tamperedCt[0] ^= 0xff
  assert.equal(openChannel(consumed.key, { method: 'POST', originalUrl: '/api/auth/login', body: { iv: b64u(iv), e: b64u(tamperedCt) } }, created.hid), null)

  const ch = openChannel(consumed.key, { method: 'POST', originalUrl: '/api/auth/login', body: envelope }, created.hid)
  assert.deepEqual(ch.data, { token: 'secret-123' })
  const sealedRes = ch.seal({ ok: true, uid: 'u-42' })

  const resAad = `RES\n${aad}\n${b64u(iv)}`
  const plainRes = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64u(sealedRes.iv), additionalData: new TextEncoder().encode(resAad) },
    aesKey, unb64u(sealedRes.e)
  )
  assert.deepEqual(JSON.parse(new TextDecoder().decode(plainRes)), { ok: true, uid: 'u-42' })

  await assert.rejects(() => globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64u(sealedRes.iv), additionalData: new TextEncoder().encode(`RES\n${aad}\nwrong_iv`) },
    aesKey, unb64u(sealedRes.e)
  ))
})

test('P3 Crypto: 零分配 midstate PoW 求解器与 Node SHA-256 严格一致', async () => {
  const powSalt = crypto.randomBytes(16).toString('hex')
  const hid = crypto.randomBytes(16).toString('hex')
  const nonce = await solvePowStamp(powSalt, hid, 12)
  assert.equal(verifyPow(powSalt, hid, nonce, 12), true)
  assert.equal(verifyPow(powSalt, hid, nonce + 'x', 12), false)
})
