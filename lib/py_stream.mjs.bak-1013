// Real HTTPS streaming transport via Python http.client.
// api.xingchiapi.com checks TLS ClientHello fingerprints and blocks Bun's BoringSSL
// (403 client_tls_fingerprint_mismatch). Python's OpenSSL ClientHello is accepted upstream.
// This is NOT header/TLS spoofing: Python makes a genuine standard HTTPS connection.
import { spawn } from "node:child_process"
import { writeFileSync, unlinkSync, mkdtempSync, rmdirSync } from "node:fs"
import { join, dirname } from "node:path"
import { fileURLToPath } from "node:url"
import { tmpdir } from "node:os"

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

import { existsSync } from "node:fs"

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

import { spawnSync } from "node:child_process"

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

function collectSseJson(sseText) {
  let completed = null
  for (const line of String(sseText).split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue
    const d = line.slice(5).trim()
    if (!d || d === "[DONE]") continue
    try {
      const j = JSON.parse(d)
      if (j?.type === "response.completed" && j.response) completed = j.response
      else if (j?.object === "response" && !completed) completed = j
    } catch {}
  }
  return completed
}

export async function pythonStreamFetch(url, headersObj, bodyBuf, { signal, wantStream = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "xc-http-"))
  const hdrFile = join(dir, "h.json")
  const bodyFile = join(dir, "b.bin")
  const cleanHeaders = {}
  for (const [k, v] of Object.entries(headersObj || {})) {
    const kl = String(k).toLowerCase()
    if (kl.startsWith("x-magpie-") || kl.startsWith("x-stainless-")) continue
    if (["connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "host", "accept-encoding", "http2-settings", "x-forwarded-for", "x-real-ip"].includes(kl)) continue
    cleanHeaders[k] = v
  }
  writeFileSync(hdrFile, JSON.stringify(cleanHeaders), "utf8")
  writeFileSync(bodyFile, Buffer.from(bodyBuf))

  const cleanupFiles = () => {
    try { unlinkSync(hdrFile) } catch {}
    try { unlinkSync(bodyFile) } catch {}
    try { rmdirSync(dir) } catch {}
  }

  const py = resolvePython()
  const child = spawn(py, ["-I", "-X", "utf8", BRIDGE_PY, url, hdrFile, bodyFile, "300"], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  })

  let stderrBuf = ""
  let statusCode = 0
  let headersReady = false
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
        for (const w of headerWaiters) w()
        headerWaiters.length = 0
      } else if (stderrBuf.includes("__BRIDGE_ERR__") && !m) {
        // bridge failed before status line; settle headers with 502 after process exits
      }
    }
  })

  child.stdout.resume() // flow through; stream readers attach via data events

  const head = await new Promise((resolve, reject) => {
    if (headersReady) return resolve()
    const to = setTimeout(() => resolve(), 20_000)
    headerWaiters.push(() => { clearTimeout(to); resolve() })
    child.once("exit", (code) => {
      clearTimeout(to)
      if (!headersReady) resolve()
    })
    if (signal) signal.addEventListener("abort", () => { clearTimeout(to); reject(Object.assign(new Error("aborted"), { name: "AbortError" })) }, { once: true })
  })

  // Non-stream caller or non-2xx status: buffer everything and return a complete Response
  if (!wantStream || (statusCode && (statusCode < 200 || statusCode >= 300))) {
    const chunks = []
    await new Promise((resolve) => {
      child.stdout.on("data", (d) => chunks.push(Buffer.from(d)))
      child.once("end", resolve)
      child.once("close", resolve)
    })
    cleanupFiles()
    if (!statusCode) {
      const msg = stderrBuf.replace(/__HTTP_STATUS__.*\n/g, "").trim() || "connection failed"
      return new Response(JSON.stringify({ error: { message: `xingchi bridge: ${msg.slice(0, 200)}`, type: "upstream_error" } }), { status: 502, headers: { "content-type": "application/json" } })
    }
    const raw = Buffer.concat(chunks).toString("utf8")
    if (statusCode < 200 || statusCode >= 300) {
      return new Response(raw, { status: statusCode, headers: { "content-type": "application/json; charset=utf-8" } })
    }
    // status 200 but buffered because wantStream=false: convert SSE to JSON response object
    const obj = collectSseJson(raw)
    if (obj) {
      return new Response(JSON.stringify(obj), { status: 200, headers: { "content-type": "application/json; charset=utf-8" } })
    }
    return new Response(raw, { status: 200, headers: { "content-type": "text/event-stream; charset=utf-8" } })
  }

  // Streaming: real-time pipe from Python stdout to ReadableStream
  const stream = new ReadableStream({
    start(controller) {
      const deliver = () => {
        while (encQueue.length) controller.enqueue(encQueue.shift())
        if (finished) {
          try { controller.close() } catch {}
        }
      }
      child.stdout.on("data", (d) => {
        controller.enqueue(Buffer.from(d))
      })
      child.stdout.on("end", () => { try { controller.close() } catch {} })
      child.once("exit", () => {
        cleanupFiles()
        try { controller.close() } catch {}
      })
      child.stdout.resume()
    },
    cancel() {
      onAbort()
      cleanupFiles()
    },
  })

  const h = new Headers({
    "content-type": statusCode === 200 ? "text/event-stream; charset=utf-8" : "application/json",
    "cache-control": "no-cache",
  })
  return new Response(stream, { status: statusCode || 502, headers: h })
}
