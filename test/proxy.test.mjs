import test from "node:test"
import assert from "node:assert/strict"
import { Readable } from "node:stream"
import { handleProxyRequest } from "../api/proxy.js"

function makeMockRes() {
  const headers = new Map()
  let body = Buffer.alloc(0)
  return {
    statusCode: 200,
    setHeader(name, value) {
      headers.set(name.toLowerCase(), value)
    },
    getHeader(name) {
      return headers.get(name.toLowerCase())
    },
    end(chunk) {
      if (chunk) {
        body = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      }
    },
    json() {
      return JSON.parse(body.toString("utf8"))
    },
    buffer() {
      return body
    },
  }
}

function makeMockReq({ method = "GET", url = "/api/proxy", headers = {}, body } = {}) {
  const stream = Readable.from(body ? [Buffer.from(body)] : [])
  stream.method = method
  stream.url = url
  stream.headers = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  )
  return stream
}

test("handles X-Proxy-Check with PROXY_TOKEN", async () => {
  const env = { PROXY_TOKEN: "tok-1, tok-2", ALLOWED_HOSTS: "210.44.16.13" }

  const resUnauth = makeMockRes()
  await handleProxyRequest(
    makeMockReq({ headers: { "x-proxy-check": "1", "x-proxy-token": "bad" } }),
    resUnauth,
    env
  )
  assert.equal(resUnauth.statusCode, 401)
  assert.equal(resUnauth.json().code, "PROXY_AUTH_REQUIRED")

  const resOk = makeMockRes()
  await handleProxyRequest(
    makeMockReq({ headers: { "x-proxy-check": "1", "x-proxy-token": "tok-2" } }),
    resOk,
    env
  )
  assert.equal(resOk.statusCode, 200)
  assert.deepEqual(resOk.json(), { ok: true, authRequired: true })
})

test("forwards raw IPv4 target and encodes Set-Cookie", async () => {
  let seenUrl = ""
  let seenCookie = ""
  const mockFetch = async (url, init) => {
    seenUrl = url
    seenCookie = init.headers.get("cookie")
    const headers = new Headers({
      "content-type": "image/jpeg",
      "set-cookie": "JSESSIONID=ABC123; Path=/; HttpOnly",
    })
    return new Response(new Uint8Array([0xff, 0xd8, 0xff]), { status: 200, headers })
  }

  const res = makeMockRes()
  await handleProxyRequest(
    makeMockReq({
      url: "/api/proxy?url=" + encodeURIComponent("http://210.44.16.13/yzm"),
      headers: {
        origin: "https://orahako.welain.com",
        "x-proxy-token": "secret",
        "x-proxy-cookie": "JSESSIONID=OLD",
      },
    }),
    res,
    { PROXY_TOKEN: "secret", ALLOWED_HOSTS: "210.44.16.13" },
    mockFetch
  )

  assert.equal(res.statusCode, 200)
  assert.equal(seenUrl, "http://210.44.16.13/yzm")
  assert.equal(seenCookie, "JSESSIONID=OLD")
  assert.equal(res.getHeader("x-proxy-status"), "200")
  assert.equal(res.getHeader("access-control-allow-origin"), "https://orahako.welain.com")
  const cookieChunks = res.getHeader("x-proxy-set-cookie")
  assert.ok(Array.isArray(cookieChunks) && cookieChunks.length === 1)
  const decoded = JSON.parse(Buffer.from(cookieChunks[0], "base64").toString("utf8"))
  assert.deepEqual(decoded, ["JSESSIONID=ABC123; Path=/; HttpOnly"])
  assert.deepEqual([...res.buffer()], [0xff, 0xd8, 0xff])
})

test("blocks private/loopback targets even with wildcard", async () => {
  const res = makeMockRes()
  await handleProxyRequest(
    makeMockReq({
      url: "/api/proxy?url=" + encodeURIComponent("http://127.0.0.1/admin"),
      headers: { "x-proxy-token": "secret" },
    }),
    res,
    { PROXY_TOKEN: "secret", ALLOWED_HOSTS: "*" },
    async () => {
      throw new Error("should not call fetch")
    }
  )
  assert.equal(res.statusCode, 403)
})
