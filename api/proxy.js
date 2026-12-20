/**
 * Orahako Web Edge Proxy — Vercel Node.js Serverless Function.
 *
 * Uses Node.js runtime (NOT Edge Runtime) so raw IPv4 targets such as
 * http://210.44.16.13 can be fetched directly with their native Host header.
 *
 * Environment variables:
 * - ALLOWED_HOSTS   (optional, merged with DEFAULT_ALLOWED_HOSTS): comma-separated host rules
 * - PROXY_TOKEN     (recommended): comma-separated bearer tokens checked via X-Proxy-Token
 * - ALLOWED_ORIGINS (optional, merged with DEFAULT_ALLOWED_ORIGINS): comma-separated CORS origins
 */

const DEFAULT_ALLOWED_ORIGINS = new Set([
  "https://orahako.welain.com",
  "http://localhost:3000",
  "http://localhost:3010",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:3010",
])

const DEFAULT_ALLOWED_HOSTS = ["210.44.16.13"]

const SKIP_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
  "accept-encoding",
  "proxy-authorization",
  "proxy-authenticate",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-real-ip",
  "x-vercel-id",
  "x-vercel-forwarded-for",
  "x-vercel-ip-country",
  "x-vercel-ip-city",
  "x-vercel-ip-latitude",
  "x-vercel-ip-longitude",
  "x-vercel-ip-timezone",
  "x-vercel-deployment-url",
  "x-vercel-proxied-for",
  "x-vercel-oidc-token",
  "via",
  "trailer",
  "te",
  "cookie",
  "user-agent",
  "referer",
  "origin",
  "x-proxy-cookie",
  "x-proxy-ua",
  "x-proxy-referer",
  "x-proxy-origin",
  "x-proxy-target",
  "x-proxy-token",
  "x-proxy-check",
  "if-modified-since",
  "if-none-match",
])

const SKIP_RESPONSE_HEADERS = new Set([
  "set-cookie",
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "cache-control",
  "expires",
  "pragma",
  "etag",
  "last-modified",
])

const HEADER_VALUE_MAX = 3500

export const config = {
  api: {
    bodyParser: false,
  },
}

function parseCsvEnv(env, key) {
  const raw = env?.[key]
  if (typeof raw !== "string") return []
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
}

function parseAllowedOrigins(env) {
  const extra = parseCsvEnv(env, "ALLOWED_ORIGINS")
  if (extra.length === 0) return DEFAULT_ALLOWED_ORIGINS
  const merged = new Set(DEFAULT_ALLOWED_ORIGINS)
  for (const item of extra) merged.add(item)
  return merged
}

function parseAllowedHosts(env) {
  const merged = [...DEFAULT_ALLOWED_HOSTS, ...parseCsvEnv(env, "ALLOWED_HOSTS")]
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean)
  return [...new Set(merged)]
}

function parseProxyTokens(env) {
  return parseCsvEnv(env, "PROXY_TOKEN")
}

function isPrivateIpv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (!match) return false
  const octets = match.slice(1).map(Number)
  if (octets.some((n) => n > 255)) return true
  const [a, b] = octets
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  )
}

function isPrivateOrLoopbackHost(hostname) {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "")
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal")
  ) {
    return true
  }
  if (isPrivateIpv4(lower)) return true
  if (lower.includes(":")) {
    if (lower === "::1" || lower === "::" || lower.startsWith("::ffff:")) return true
    const firstSegment = Number.parseInt(lower.split(":")[0] || "0", 16)
    if (!Number.isNaN(firstSegment)) {
      if ((firstSegment & 0xfe00) === 0xfc00) return true
      if ((firstSegment & 0xffc0) === 0xfe80) return true
      if ((firstSegment & 0xff00) === 0xff00) return true
    }
  }
  return false
}

function evaluateTargetHost(hostname, allowedHosts, hasProxyToken) {
  if (isPrivateOrLoopbackHost(hostname)) {
    return { allowed: false, status: 403, message: `target host not allowed: ${hostname}` }
  }
  if (allowedHosts.length === 0) {
    return { allowed: false, status: 500, message: "ALLOWED_HOSTS is not configured" }
  }
  const lower = hostname.toLowerCase()
  for (const rule of allowedHosts) {
    if (rule === "*") {
      if (!hasProxyToken) {
        return {
          allowed: false,
          status: 500,
          message: 'ALLOWED_HOSTS="*" requires PROXY_TOKEN to be configured',
        }
      }
      return { allowed: true }
    }
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(1)
      if (lower.endsWith(suffix) && lower.length > suffix.length) {
        return { allowed: true }
      }
    } else if (lower === rule) {
      return { allowed: true }
    }
  }
  return { allowed: false, status: 403, message: `target host not allowed: ${hostname}` }
}

function timingSafeEqual(a, b) {
  const enc = new TextEncoder()
  const ba = enc.encode(a)
  const bb = enc.encode(b)
  let diff = ba.length ^ bb.length
  const len = Math.max(ba.length, bb.length, 1)
  for (let i = 0; i < len; i++) {
    diff |= (ba.length ? ba[i % ba.length] : 0) ^ (bb.length ? bb[i % bb.length] : 0)
  }
  return diff === 0
}

function encodeSetCookies(setCookies) {
  if (setCookies.length === 0) return []
  const b64 = Buffer.from(JSON.stringify(setCookies), "utf8").toString("base64")
  const chunks = []
  for (let i = 0; i < b64.length; i += HEADER_VALUE_MAX) {
    chunks.push(b64.slice(i, i + HEADER_VALUE_MAX))
  }
  return chunks
}

function getHeader(headers, name) {
  const val = headers?.[name.toLowerCase()]
  if (Array.isArray(val)) return val.join(", ")
  return typeof val === "string" ? val : ""
}

function resolveOrigin(req, env) {
  const origin = getHeader(req.headers, "origin")
  if (!origin) return null
  if (!parseAllowedOrigins(env).has(origin)) return "DENY"
  return origin
}

function setCorsHeaders(res, origin) {
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin)
    res.setHeader("Access-Control-Expose-Headers", "*")
  }
}

function sendJson(res, status, body, origin) {
  res.statusCode = status
  res.setHeader("Content-Type", "application/json")
  res.setHeader("Cache-Control", "no-store")
  setCorsHeaders(res, origin)
  res.end(JSON.stringify(body))
}

function sendError(res, status, message, origin, code) {
  sendJson(res, status, code ? { error: message, code } : { error: message }, origin)
}

async function readRequestBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (Buffer.isBuffer(req.body)) return req.body
    if (typeof req.body === "string") return Buffer.from(req.body, "utf8")
    if (req.body instanceof Uint8Array) return Buffer.from(req.body)
    return Buffer.from(JSON.stringify(req.body), "utf8")
  }
  const chunks = []
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  }
  return Buffer.concat(chunks)
}

export async function handleProxyRequest(req, res, env = process.env, fetchImpl = fetch) {
  const origin = resolveOrigin(req, env)
  if (origin === "DENY") {
    return sendError(res, 403, "origin not allowed", null)
  }

  if (req.method === "OPTIONS") {
    res.statusCode = 204
    setCorsHeaders(res, origin)
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Authorization, Content-Type, X-Requested-With, X-Proxy-Cookie, X-Proxy-Ua, X-Proxy-Referer, X-Proxy-Origin, X-Proxy-Target, X-Proxy-Manual-Redirect, X-Proxy-Token, X-Proxy-Check"
    )
    res.setHeader("Access-Control-Max-Age", "86400")
    res.end()
    return
  }

  const isCheck = getHeader(req.headers, "x-proxy-check") === "1"
  const proxyTokens = parseProxyTokens(env)
  if (proxyTokens.length > 0) {
    const presented = getHeader(req.headers, "x-proxy-token")
    if (!proxyTokens.some((t) => timingSafeEqual(t, presented))) {
      return sendJson(
        res,
        isCheck ? 401 : 403,
        { ok: false, error: "proxy token required", code: "PROXY_AUTH_REQUIRED" },
        origin
      )
    }
  }

  if (isCheck) {
    return sendJson(res, 200, { ok: true, authRequired: proxyTokens.length > 0 }, origin)
  }

  const reqUrl = new URL(req.url || "/", "http://localhost")
  const targetRaw = getHeader(req.headers, "x-proxy-target") || reqUrl.searchParams.get("url")
  if (!targetRaw) {
    return sendError(res, 400, "missing proxy target", origin)
  }

  let target
  try {
    target = new URL(targetRaw)
  } catch {
    return sendError(res, 400, 'invalid "url" query parameter', origin)
  }

  if (target.protocol !== "https:" && target.protocol !== "http:") {
    return sendError(res, 400, "only http/https targets are allowed", origin)
  }

  const allowedHosts = parseAllowedHosts(env)
  const hostCheck = evaluateTargetHost(target.hostname, allowedHosts, proxyTokens.length > 0)
  if (!hostCheck.allowed) {
    return sendError(res, hostCheck.status, hostCheck.message, origin)
  }

  if (target.port !== "") {
    return sendError(res, 400, "non-default port not allowed", origin)
  }
  if (target.username || target.password) {
    return sendError(res, 400, "url userinfo not allowed", origin)
  }

  target.hash = ""

  const upstreamHeaders = new Headers()
  for (const [name, rawVal] of Object.entries(req.headers || {})) {
    if (rawVal === undefined) continue
    const lower = name.toLowerCase()
    if (SKIP_REQUEST_HEADERS.has(lower) || lower.startsWith("x-proxy-")) continue
    upstreamHeaders.set(name, Array.isArray(rawVal) ? rawVal.join(", ") : String(rawVal))
  }

  const cookie = getHeader(req.headers, "x-proxy-cookie")
  if (cookie) upstreamHeaders.set("Cookie", cookie)
  const ua = getHeader(req.headers, "x-proxy-ua")
  upstreamHeaders.set(
    "User-Agent",
    ua ||
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
  )
  const referer = getHeader(req.headers, "x-proxy-referer")
  if (referer) upstreamHeaders.set("Referer", referer)
  const xOrigin = getHeader(req.headers, "x-proxy-origin")
  if (xOrigin) upstreamHeaders.set("Origin", xOrigin)

  const hasBody = req.method !== "GET" && req.method !== "HEAD"
  const body = hasBody ? await readRequestBody(req) : undefined

  let upstream
  try {
    upstream = await fetchImpl(target.toString(), {
      method: req.method,
      headers: upstreamHeaders,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(25000),
    })
  } catch {
    return sendError(res, 502, "upstream fetch failed", origin)
  }

  const status = upstream.status
  const nullBody = req.method === "HEAD" || status === 204 || status === 304 || status === 205
  const upstreamBody = nullBody ? Buffer.alloc(0) : Buffer.from(await upstream.arrayBuffer())

  res.statusCode = 200
  upstream.headers.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (SKIP_RESPONSE_HEADERS.has(lower) || lower.startsWith("access-control-")) return
    res.setHeader(name, value)
  })

  const setCookies =
    typeof upstream.headers.getSetCookie === "function" ? upstream.headers.getSetCookie() : []
  const encodedCookies = encodeSetCookies(setCookies)
  if (encodedCookies.length > 0) {
    res.setHeader("x-proxy-set-cookie", encodedCookies)
  }

  res.setHeader("x-proxy-status", String(status))
  res.setHeader("Cache-Control", "no-store")
  setCorsHeaders(res, origin)
  res.end(upstreamBody)
}

export default async function handler(req, res) {
  return handleProxyRequest(req, res, process.env, fetch)
}
