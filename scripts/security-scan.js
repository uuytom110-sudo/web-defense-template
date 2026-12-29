import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createWebDefenseKit, STRICT_CSP } from '../server/defenseKit.js'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const SCAN_DIRS = ['server', 'edge', 'client']

function walk(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walk(full, acc)
    else if (entry.name.endsWith('.js') || entry.name.endsWith('.mjs')) acc.push(full)
  }
  return acc
}

const findings = []

// 1. 静态规则扫描（包含禁止明文共享密钥上线路校验）
const STATIC_RULES = [
  { id: 'NO_EVAL', re: /(?<!\.)\beval\s*\(|\bnew\s+Function\s*\(/, msg: '禁止使用 eval / new Function' },
  { id: 'NO_CHILD_PROCESS', re: /\bchild_process\b/, msg: '运行期代码禁止引入 child_process' },
  { id: 'NO_INNER_HTML', re: /\.(innerHTML|outerHTML)\s*=|document\.write\s*\(/, msg: '禁止使用不安全 DOM 注入 API' },
  { id: 'NO_TLS_BYPASS', re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED/, msg: '禁止关闭 TLS 证书校验' },
  { id: 'NO_HARDCODED_SECRET', re: /ORIGIN_SECRET\s*=\s*['"][^'"]{8,}['"]|SESSION_KEYS\s*=\s*['"][^'"]{8,}['"]/, msg: '禁止在代码中硬编码生产密钥' },
  { id: 'NO_PLAINTEXT_EDGE_HEADER', re: /\.set\s*\(\s*['"]x-origin-secret['"]/i, msg: '禁止将明文共享密钥放在请求头传输（必须使用 X-Edge-Auth HMAC）' }
]

for (const relDir of SCAN_DIRS) {
  const absDir = path.join(ROOT, relDir)
  if (!fs.existsSync(absDir)) continue
  for (const file of walk(absDir)) {
    const rel = path.relative(ROOT, file)
    const content = fs.readFileSync(file, 'utf8')
    for (const rule of STATIC_RULES) {
      if (rule.re.test(content)) findings.push(`[${rule.id}] ${rel}: ${rule.msg}`)
    }
  }
}

// 2. 运行期安全基线校验
if (/unsafe-inline|unsafe-eval/i.test(STRICT_CSP)) {
  findings.push('[STRICT_CSP_DEFAULT] STRICT_CSP 默认策略不能包含 unsafe-inline 或 unsafe-eval')
}

const prevEnv = process.env.NODE_ENV
try {
  process.env.NODE_ENV = 'production'
  let threwMissing = false
  try { createWebDefenseKit({ originSecret: '', keyring: 'k1:' + 'a'.repeat(64) }) } catch { threwMissing = true }
  if (!threwMissing) findings.push('[FAIL_CLOSED_ORIGIN] 生产态缺少 ORIGIN_SECRET 未拒绝启动')

  let threwWeak = false
  try { createWebDefenseKit({ originSecret: 'replace-with-real-secret-value-000000000000', keyring: 'k1:' + 'a'.repeat(64) }) } catch { threwWeak = true }
  if (!threwWeak) findings.push('[FAIL_CLOSED_PLACEHOLDER] 生产态占位符 ORIGIN_SECRET 未拒绝启动')

  let threwSession = false
  try { createWebDefenseKit({ originSecret: '9f8e7d6c5b4a39281716151413121110ab', keyring: '' }) } catch { threwSession = true }
  if (!threwSession) findings.push('[FAIL_CLOSED_SESSION] 生产态缺少 SESSION_KEYS 未拒绝启动')
} finally {
  process.env.NODE_ENV = prevEnv
}

// 3. 验证默认安全头运行时不包含 unsafe-inline
const kit = createWebDefenseKit({ requireEdge: false })
const headers = {}
kit.securityHeaders({ headers: {} }, {
  locals: {},
  setHeader: (k, v) => { headers[k.toLowerCase()] = v },
  removeHeader: () => {}
}, () => {})
if (/unsafe-inline|unsafe-eval/i.test(headers['content-security-policy'] || '')) {
  findings.push('[RUNTIME_CSP] 运行期默认 CSP 包含 unsafe-inline / unsafe-eval')
}

if (findings.length) {
  console.error('Security scan FAILED:\n' + findings.map(f => ` - ${f}`).join('\n'))
  process.exit(1)
}
console.log('Security scan PASSED: 0 findings across static + runtime baseline checks.')
