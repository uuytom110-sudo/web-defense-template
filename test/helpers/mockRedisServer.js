import net from 'node:net'

function encodeResp(val) {
  if (val === null || val === undefined) return '$-1\r\n'
  if (typeof val === 'number') return `:${Math.trunc(val)}\r\n`
  if (val instanceof Error) return `-ERR ${val.message}\r\n`
  if (val && val._simple) return `+${val._simple}\r\n`
  const s = String(val)
  return `$${Buffer.byteLength(s)}\r\n${s}\r\n`
}

function parseCommands(buf) {
  const cmds = []
  let off = 0
  while (off < buf.length) {
    if (buf[off] !== 42) break
    const lineEnd = buf.indexOf('\r\n', off)
    if (lineEnd === -1) break
    const argc = Number(buf.subarray(off + 1, lineEnd).toString('utf8'))
    let cur = lineEnd + 2
    const args = []
    let complete = true
    for (let i = 0; i < argc; i++) {
      if (cur >= buf.length || buf[cur] !== 36) { complete = false; break }
      const lenEnd = buf.indexOf('\r\n', cur)
      if (lenEnd === -1) { complete = false; break }
      const len = Number(buf.subarray(cur + 1, lenEnd).toString('utf8'))
      const dataStart = lenEnd + 2
      const dataEnd = dataStart + len
      if (dataEnd + 2 > buf.length) { complete = false; break }
      args.push(buf.subarray(dataStart, dataEnd).toString('utf8'))
      cur = dataEnd + 2
    }
    if (!complete) break
    cmds.push(args)
    off = cur
  }
  return { cmds, rest: buf.subarray(off) }
}

export async function startMockRedisServer() {
  const kv = new Map()
  const zsets = new Map()

  const liveKv = k => {
    const r = kv.get(k)
    if (!r) return null
    if (r.exp !== null && r.exp <= Date.now()) { kv.delete(k); return null }
    return r
  }

  const liveZset = k => {
    const r = zsets.get(k)
    if (!r) return null
    if (r.exp !== null && r.exp <= Date.now()) { zsets.delete(k); return null }
    return r
  }

  function exec(args) {
    const cmd = String(args[0] || '').toUpperCase()
    if (cmd === 'PING') return { _simple: 'PONG' }
    if (cmd === 'QUIT') return { _simple: 'OK' }
    if (cmd === 'GET') return liveKv(args[1])?.value ?? null
    if (cmd === 'DEL') {
      let n = 0
      for (let i = 1; i < args.length; i++) {
        if (kv.delete(args[i])) n++
        if (zsets.delete(args[i])) n++
      }
      return n
    }
    if (cmd === 'GETDEL') {
      const r = liveKv(args[1])
      kv.delete(args[1])
      return r?.value ?? null
    }
    if (cmd === 'SET') {
      const key = args[1], val = args[2]
      let exp = null, nx = false
      for (let i = 3; i < args.length; i++) {
        const flag = String(args[i]).toUpperCase()
        if (flag === 'PX') exp = Date.now() + Number(args[++i])
        else if (flag === 'EX') exp = Date.now() + Number(args[++i]) * 1000
        else if (flag === 'NX') nx = true
      }
      if (nx && liveKv(key)) return null
      kv.set(key, { value: val, exp })
      return { _simple: 'OK' }
    }
    if (cmd === 'ZREM') {
      const z = liveZset(args[1])
      if (!z) return 0
      let removed = 0
      for (let i = 2; i < args.length; i++) if (z.members.delete(args[i])) removed++
      return removed
    }
    if (cmd === 'EVAL') {
      const script = args[1]
      const numKeys = Number(args[2])
      const key = args[3]
      const argv = args.slice(3 + numKeys)
      if (script.includes('INCRBY')) {
        const ttlMs = Number(argv[0])
        const delta = Number(argv[1] ?? 1)
        const cur = liveKv(key)
        const next = (cur ? Number(cur.value) : 0) + delta
        const exp = (cur && cur.exp !== null && next !== delta) ? cur.exp : Date.now() + ttlMs
        kv.set(key, { value: String(next), exp })
        return next
      }
      if (script.includes('ZREMRANGEBYSCORE')) {
        const member = argv[0]
        const max = Number(argv[1])
        const ttlMs = Number(argv[2])
        const now = Date.now()
        let z = liveZset(key)
        if (!z) { z = { members: new Map(), exp: null }; zsets.set(key, z) }
        for (const [m, score] of z.members) if (score <= now) z.members.delete(m)
        if (z.members.size >= max) return 0
        z.members.set(member, now + ttlMs)
        z.exp = now + ttlMs
        return 1
      }
      return new Error('UNSUPPORTED_EVAL')
    }
    return new Error(`UNSUPPORTED_CMD ${cmd}`)
  }

  const sockets = new Set()
  const server = net.createServer(sock => {
    sockets.add(sock)
    let buf = Buffer.alloc(0)
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk])
      const { cmds, rest } = parseCommands(buf)
      buf = rest
      for (const args of cmds) {
        sock.write(encodeResp(exec(args)))
        if (String(args[0] || '').toUpperCase() === 'QUIT') sock.end()
      }
    })
    sock.on('close', () => sockets.delete(sock))
  })

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  return {
    url: `redis://127.0.0.1:${port}`,
    port,
    close: () => new Promise(resolve => {
      for (const s of sockets) s.destroy()
      server.close(resolve)
    })
  }
}
