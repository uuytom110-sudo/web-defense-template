import http from 'node:http'

export function createMiniApp() {
  const layers = []
  const app = {
    disable() {},
    use(prefixOrFn, fn) {
      if (typeof prefixOrFn === 'function') layers.push({ method: null, path: null, fn: prefixOrFn })
      else layers.push({ method: null, prefix: prefixOrFn, fn })
    },
    get(path, ...fns) { for (const fn of fns) layers.push({ method: 'GET', path, fn }) },
    post(path, ...fns) { for (const fn of fns) layers.push({ method: 'POST', path, fn }) },
    listen(port = 0, host = '127.0.0.1') {
      const server = http.createServer((req, res) => handle(req, res))
      return new Promise(resolve => server.listen(port, host, () => resolve(server)))
    }
  }

  function decorate(req, res) {
    req.originalUrl = req.url
    req.path = (req.url || '/').split('?')[0]
    req.ip = req.socket?.remoteAddress || ''
    req.get = name => req.headers[String(name).toLowerCase()]
    res.locals = {}
    res.status = code => { res.statusCode = code; return res }
    res.set = (k, v) => { res.setHeader(k, v); return res }
    res.removeHeader = res.removeHeader.bind(res)
    res.json = obj => {
      if (!res.headersSent) res.setHeader('Content-Type', 'application/json; charset=utf-8')
      res.end(JSON.stringify(obj))
      return res
    }
  }

  async function handle(req, res) {
    decorate(req, res)
    let idx = 0
    const next = err => {
      while (idx < layers.length) {
        const layer = layers[idx++]
        if (err) {
          if (layer.fn.length === 4) {
            try { return layer.fn(err, req, res, next) } catch (e) { err = e; continue }
          }
          continue
        }
        if (layer.fn.length === 4) continue
        if (layer.method && (layer.method !== req.method || layer.path !== req.path)) continue
        if (layer.prefix && !req.path.startsWith(layer.prefix)) continue
        try {
          const out = layer.fn(req, res, next)
          if (out && typeof out.then === 'function') out.catch(next)
          return
        } catch (e) {
          return next(e)
        }
      }
      if (!res.headersSent) {
        if (err) { res.status(500).json({ error: 'INTERNAL_ERROR' }) }
        else { res.status(404).json({ error: 'NOT_FOUND' }) }
      }
    }
    next()
  }

  return app
}

export const miniExpress = {
  json({ limit = '48kb' } = {}) {
    const maxBytes = typeof limit === 'number'
      ? limit
      : String(limit).toLowerCase().endsWith('kb')
        ? parseInt(limit, 10) * 1024
        : parseInt(limit, 10) || 49152
    return (req, res, next) => {
      if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next()
      let total = 0
      const chunks = []
      let aborted = false
      req.on('data', chunk => {
        if (aborted) return
        total += chunk.length
        if (total > maxBytes) {
          aborted = true
          return next(Object.assign(new Error('Payload too large'), { type: 'entity.too.large' }))
        }
        chunks.push(chunk)
      })
      req.on('end', () => {
        if (aborted) return
        const raw = Buffer.concat(chunks).toString('utf8').trim()
        if (!raw) { req.body = {}; return next() }
        try {
          req.body = JSON.parse(raw)
          next()
        } catch {
          next(Object.assign(new Error('Invalid JSON'), { type: 'entity.parse.failed' }))
        }
      })
      req.on('error', next)
    }
  }
}
