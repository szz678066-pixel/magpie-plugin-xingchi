// Real HTTPS streaming transport via Python http.client.
// api.xingchiapi.com checks TLS ClientHello fingerprints and blocks Bun's BoringSSL
// (403 client_tls_fingerprint_mismatch). Python's OpenSSL ClientHello is accepted upstream.
// Headers (including Authorization) and request body are passed via stdin JSON —
// never written to disk, so API keys cannot leak into leftover %TEMP% files.
import { spawn, spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { join, dirname } from "node:path"
import { fileURLToPath } from "node:url"

const __here = dirname(fileURLToPath(import.meta.url))
const BRIDGE_PY = join(__here, "http_bridge.py")

function pythonCandidates() {
  const out = []
  if (process.env.XINGCHI_PYTHON) out.push(process.env.XINGCHI_PYTHON)
  out.push("python", "python3")
  if (process.env.LOCALAPPDATA) {
    out.push(join(process.env.LOCALAPPDATA, "Programs", "Python", "Python311", "python.exe"))
    out.push(join(process.env.LOCALAPPDATA, "Programs", "Python", "Python312", "python.exe"))
  }
  out.push("C:\\Python311\\python.exe", "D:\\Python\\python.exe")
  return out
}

let cachedPython = null
function tryPythonCmd(cand) {
  if (cand.includes("\\") || cand.includes("/")) {
    if (!existsSync(cand)) return false
  }
  try {
    const r = spawnSync(cand, ["-I", "-c", "import http.client,ssl;print('XC_OK')"], { encoding: "utf8", timeout: 4000, windowsHide: true })
    return r.status === 0 && String(r.stdout).includes("XC_OK")
  } catch {
    return false
  }
}

function resolvePython() {
  if (cachedPython) return cachedPython
  for (const cand of pythonCandidates()) {
    if (tryPythonCmd(cand)) {
      cachedPython = cand
      return cand
    }
  }
  cachedPython = "python"
  return cachedPython
}

function numStatus(v) {
  const n = Number(v)
  return Number.isFinite(n) && n >= 400 && n < 600 ? Math.round(n) : 0
}

function inspectSse(sseText) {
  let completed = null
  let failed = null
  for (const line of String(sseText).split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue
    const d = line.slice(5).trim()
    if (!d || d === "[DONE]") continue
    try {
      const j = JSON.parse(d)
      if (j?.type === "response.completed" && j.response) completed = j.response
      else if (j?.object === "response" && j?.status === "completed" && !completed) completed = j
      else if (j?.type === "response.failed" || j?.type === "error" || j?.error) {
        const e = j.error || j.response?.error || j
        failed = {
          message: String(e?.message || j.message || "upstream response failed"),
          code: e?.code != null ? String(e.code) : (j.code != null ? String(j.code) : "upstream_error"),
          type: String(e?.type || "upstream_error"),
          status: numStatus(e?.status) || numStatus(e?.code) || (() => { const m = /HTTP (\d{3})/i.exec(String(e?.message || "")); return m ? numStatus(m[1]) : 0 })(),
        }
      }
    } catch {}
  }
  if (!completed || completed.status === "failed" || completed.status === "cancelled") {
    return { completed: null, failed: failed || { message: "xingchi bridge: stream ended without response.completed", code: "upstream_incomplete", type: "upstream_error", status: 502 } }
  }
  return { completed, failed: null }
}

export async function pythonStreamFetch(url, headersObj, bodyBuf, { signal, wantStream = true } = {}) {
  const cleanHeaders = {}
  for (const [k, v] of Object.entries(headersObj || {})) {
    const kl = String(k).toLowerCase()
    if (kl.startsWith("x-magpie-") || kl.startsWith("x-stainless-")) continue
    if (["connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "host", "accept-encoding", "http2-settings", "x-forwarded-for", "x-real-ip"].includes(kl)) continue
    cleanHeaders[k] = v
  }

  const py = resolvePython()
  const child = spawn(py, ["-I", "-X", "utf8", BRIDGE_PY, url, "-", "300"], {
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  })

  const stdinPayload = JSON.stringify({ headers: cleanHeaders, body_b64: Buffer.from(bodyBuf).toString("base64") })
  child.stdin.on("error", () => {})
  try {
    child.stdin.write(stdinPayload, "utf8")
    child.stdin.end()
  } catch {}

  let stderrBuf = ""
  let statusCode = 0
  let headersReady = false
  let exited = false
  let headerTimedOut = false
  const headerWaiters = []

  const onAbort = () => {
    try { child.kill("SIGKILL") } catch {}
    try { child.kill() } catch {}
  }
  if (signal) {
    if (signal.aborted) onAbort()
    else signal.addEventListener("abort", onAbort, { once: true })
  }

  child.stderr.setEncoding("utf8")
  child.stderr.on("data", (d) => {
    stderrBuf += d
    if (!headersReady) {
      const m = stderrBuf.match(/__HTTP_STATUS__ (\d+)/)
      if (m) {
        statusCode = Number(m[1])
        headersReady = true
        for (const w of headerWaiters.splice(0)) w()
      }
    }
  })

  // Buffer stdout from the very start so bytes arriving before/during head await are never lost.
  let preChunks = []
  let liveOnData = null
  let liveOnEnd = null
  child.stdout.on("data", (d) => {
    if (liveOnData) liveOnData(d)
    else preChunks.push(Buffer.from(d))
  })
  const notifyEnd = () => {
    if (liveOnEnd) { const f = liveOnEnd; liveOnEnd = null; f() }
  }
  child.stdout.on("end", notifyEnd)
  child.stdout.on("close", notifyEnd)
  child.once("exit", () => { exited = true; notifyEnd() })

  const headerTimeoutMs = Math.max(200, Number(process.env.XINGCHI_HEADER_TIMEOUT_MS) || 20_000)
  await new Promise((resolve, reject) => {
    if (headersReady || exited) return resolve()
    const onSig = () => { clearTimeout(to); reject(Object.assign(new Error("aborted"), { name: "AbortError" })) }
    const to = setTimeout(() => {
      headerTimedOut = true
      signal?.removeEventListener("abort", onSig)
      if (!headersReady) onAbort()
      resolve()
    }, headerTimeoutMs)
    headerWaiters.push(() => { clearTimeout(to); signal?.removeEventListener("abort", onSig); resolve() })
    child.once("exit", () => { clearTimeout(to); signal?.removeEventListener("abort", onSig); resolve() })
    if (signal) {
      if (signal.aborted) return onSig()
      signal.addEventListener("abort", onSig, { once: true })
    }
  })

  // Non-stream caller or non-2xx status: buffer everything and return a complete Response
  if (!wantStream || (statusCode && (statusCode < 200 || statusCode >= 300))) {
    const chunks = preChunks
    preChunks = []
    if (!exited) {
      await new Promise((resolve) => {
        liveOnData = (d) => chunks.push(Buffer.from(d))
        liveOnEnd = () => { liveOnData = null; resolve() }
        if (exited) { liveOnData = null; resolve() }
      })
    }
    if (signal) signal.removeEventListener("abort", onAbort)
    if (!statusCode) {
      const msg = headerTimedOut ? `header timeout after ${headerTimeoutMs}ms` : (stderrBuf.replace(/__HTTP_STATUS__.*\n/g, "").replace(/__BRIDGE_ERR__/g, "").trim() || "connection failed")
      const st = headerTimedOut ? 504 : 502
      return new Response(JSON.stringify({ error: { message: `xingchi bridge: ${msg.slice(0, 200)}`, type: headerTimedOut ? "timeout_error" : "upstream_error", code: headerTimedOut ? "upstream_timeout" : "upstream_error", status: st, ...(headerTimedOut ? { headers: { "retry-after": "10" } } : {}) } }), {
        status: st,
        headers: { "content-type": "application/json", ...(headerTimedOut ? { "retry-after": "10" } : {}) },
      })
    }
    const raw = Buffer.concat(chunks).toString("utf8")
    if (statusCode < 200 || statusCode >= 300) {
      return new Response(raw, { status: statusCode, headers: { "content-type": "application/json; charset=utf-8" } })
    }
    const { completed, failed } = inspectSse(raw)
    if (failed) {
      const st = failed.status || (failed.code === "content_filter" ? 400 : 502)
      return new Response(JSON.stringify({ error: { message: failed.message, type: failed.type || "upstream_error", code: failed.code || "upstream_error", status: st } }), { status: st, headers: { "content-type": "application/json; charset=utf-8" } })
    }
    if (completed) {
      return new Response(JSON.stringify(completed), { status: 200, headers: { "content-type": "application/json; charset=utf-8" } })
    }
    return new Response(raw, { status: 200, headers: { "content-type": "text/event-stream; charset=utf-8" } })
  }

  // Streaming: replay buffered prefix then pipe live chunks without gaps
  const initial = preChunks
  preChunks = []
  const stream = new ReadableStream({
    start(controller) {
      let closed = false
      const closeOnce = () => {
        if (closed) return
        closed = true
        liveOnData = null
        liveOnEnd = null
        if (signal) signal.removeEventListener("abort", onAbort)
        try { controller.close() } catch {}
      }
      liveOnData = (d) => { if (!closed) { try { controller.enqueue(Buffer.from(d)) } catch {} } }
      liveOnEnd = closeOnce
      try {
        for (const c of initial) controller.enqueue(c)
      } catch {}
      if (exited) closeOnce()
      else child.once("exit", closeOnce)
    },
    cancel() {
      liveOnData = null
      liveOnEnd = null
      if (signal) signal.removeEventListener("abort", onAbort)
      onAbort()
    },
  })

  const h = new Headers({
    "content-type": statusCode === 200 ? "text/event-stream; charset=utf-8" : "application/json",
    "cache-control": "no-cache",
  })
  return new Response(stream, { status: statusCode || 502, headers: h })
}
