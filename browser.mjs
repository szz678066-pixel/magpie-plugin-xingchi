// 浏览器登录：起一个带调试端口的 Google Chrome（绝不回退 Edge/默认浏览器），用 CDP 读页面里的会话令牌。
//
// 为什么不用邮箱密码直接登录：星驰面板的登录被 Cloudflare Turnstile 强制守着，
// 程序化提交会被拒（POST /api/v1/auth/login 返回
// "turnstile verification failed"）。真人用自己的浏览器点一下就绕开了。
//
// 做法与社区插件（opencode-agnes-auth 等）一致：
//   1. 每次用全新的临时 user-data-dir 起一个浏览器窗口，打开登录页；
//   2. 用户在窗口里正常登录；
//   3. 插件轮询页面里的 localStorage，拿到 auth_token / refresh_token；
//   4. 关掉浏览器，把令牌交给 magpie。
//
// 不复用旧 profile，避免添加账号时直接接收上次的令牌；关闭时清理本次目录。

import { spawn } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync } from "node:fs"
import { rm } from "node:fs/promises"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { findChromeExe } from "./lib/chrome-login.mjs"

const activeBrowsers = new Set()
process.once("exit", () => {
  for (const child of activeBrowsers) {
    try {
      child.kill("SIGKILL")
    } catch {}
  }
})

export function browserArgs(profile, port, url) {
  return [
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${port}`,
    "--remote-debugging-address=127.0.0.1",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-background-mode",
    "--new-window",
    url,
  ]
}

export function browserProfileDir(env = process.env) {
  if (env.XINGCHI_PROFILE) return env.XINGCHI_PROFILE
  if (env.XINGCHI_PROFILE_ROOT) return env.XINGCHI_PROFILE_ROOT
  if (env.MAGPIE_DATA_DIR) return join(env.MAGPIE_DATA_DIR, "xingchi", "profiles")
  return "D:/MagpieData/xingchi/profiles"
}

export function findBrowser(platform = process.platform, env = process.env) {
  return findChromeExe(env)
}

export function browserUnavailableMessage() {
  return "未检测到本机安装的 Google Chrome（chrome.exe）。请先安装 Chrome，或设置 XINGCHI_BROWSER / MAGPIE_CHROME_EXE 指向 chrome.exe；插件不会回退使用 Edge 或默认浏览器。服务器/Docker 用户可选择「Xingchi 网页令牌」登录。"
}

export function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.on("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port
      server.close(() => resolve(port))
    })
  })
}

export async function cdpTarget(port, targetPrefix) {
  try {
    const res = await fetch(`http://127.0.0.1:${port}/json/list`, {
      signal: AbortSignal.timeout(1200),
    })
    if (!res.ok) return null
    const list = await res.json()
    const matches = (target) => {
      if (target?.type !== "page" || typeof target.url !== "string" || !target.webSocketDebuggerUrl) return false
      if (target.url.startsWith(targetPrefix)) return true
      try {
        const host = new URL(target.url).hostname.toLowerCase()
        return host === "xingchiapi.com" || host.endsWith(".xingchiapi.com")
      } catch {
        return false
      }
    }
    return list.find(matches) ?? null
  } catch {
    return null
  }
}

export function cdpEvaluate(
  webSocketUrl,
  expression,
  timeout = 3000,
  WebSocketImpl = globalThis.WebSocket,
) {
  return new Promise((resolve, reject) => {
    let ws
    try {
      ws = new WebSocketImpl(webSocketUrl)
    } catch (error) {
      reject(error)
      return
    }
    const timer = setTimeout(() => {
      try {
        ws.close()
      } catch {}
      reject(new Error("CDP timed out"))
    }, timeout)
    ws.onopen = () => {
      ws.send(
        JSON.stringify({
          id: 1,
          method: "Runtime.evaluate",
          params: { expression, returnByValue: true },
        }),
      )
    }
    ws.onerror = () => {
      clearTimeout(timer)
      reject(new Error("CDP connection failed"))
    }
    ws.onmessage = (event) => {
      let message
      try {
        message = JSON.parse(String(event.data))
      } catch {
        return
      }
      if (message.id !== 1) return
      clearTimeout(timer)
      try {
        ws.close()
      } catch {}
      if (message.error) {
        reject(new Error(message.error.message || "CDP evaluation failed"))
        return
      }
      if (message.result?.exceptionDetails) {
        const details = message.result.exceptionDetails
        const text =
          details.exception?.description ||
          details.exception?.value ||
          details.text ||
          "CDP evaluation failed"
        reject(Object.assign(new Error(String(text)), { fatal: true }))
        return
      }
      resolve(message.result?.result?.value)
    }
  })
}

export function waitForExit(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve()
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, timeoutMs)
    child.once("exit", () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

// 登录页正在加载时 Chrome 可能报临时 SecurityError，给它一段宽限时间。
export async function waitForBrowserSession(
  evaluate,
  timeoutMs,
  { isActive = () => true, pollMs = 750, fatalGraceMs = 4000 } = {},
) {
  const deadline = Date.now() + timeoutMs
  let lastFatalText = ""
  let fatalSince = 0
  while (Date.now() < deadline && isActive()) {
    try {
      const value = await evaluate(
        '({access: localStorage.getItem("auth_token"), refresh: localStorage.getItem("refresh_token"), user: localStorage.getItem("auth_user"), expiresAt: localStorage.getItem("token_expires_at")})',
      )
      const access = typeof value?.access === "string" ? value.access.trim() : ""
      if (access) {
        let email
        try {
          email = value?.user ? JSON.parse(String(value.user))?.email : undefined
        } catch {}
        const expiresAt = Number(value?.expiresAt)
        return {
          accessToken: access,
          refreshToken: typeof value?.refresh === "string" ? value.refresh.trim() : "",
          email: typeof email === "string" ? email : undefined,
          expiresAt: Number.isFinite(expiresAt) && expiresAt > 0 ? expiresAt : 0,
        }
      }
      lastFatalText = ""
      fatalSince = 0
    } catch (error) {
      if (error?.fatal) {
        const text = String(error.message ?? error)
        const now = Date.now()
        if (text !== lastFatalText) {
          lastFatalText = text
          fatalSince = now
        } else if (now - fatalSince >= fatalGraceMs) {
          throw error
        }
      }
    }
    await new Promise((resolve) => setTimeout(resolve, pollMs))
  }
  if (lastFatalText) throw new Error(lastFatalText)
  return null
}

export async function openBrowserSession(
  url,
  { targetPrefix = "https://xingchiapi.com/", profileDir: profileRoot = browserProfileDir() } = {},
) {
  const browser = findChromeExe()
  if (!browser) {
    throw new Error(browserUnavailableMessage())
  }
  const port = await freePort()
  mkdirSync(profileRoot, { recursive: true, mode: 0o700 })
  const profileDir = mkdtempSync(join(profileRoot, "login-"))
  try {
    chmodSync(profileDir, 0o700)
  } catch {}

  const child = spawn(browser, browserArgs(profileDir, port, url), {
    stdio: "ignore",
    detached: false,
  })
  activeBrowsers.add(child)

  let closed = false
  let exited = false
  let spawnError = ""
  child.once("error", (error) => {
    spawnError = String(error?.message ?? error)
    exited = true
  })
  child.once("exit", () => {
    exited = true
  })

  let closing = null
  const session = {
    profilePath: profileDir,
    close,
    async evaluate(expression) {
      const target = await cdpTarget(port, targetPrefix)
      if (!target?.webSocketDebuggerUrl) return null
      return await cdpEvaluate(target.webSocketDebuggerUrl, expression)
    },
    async session(timeoutMs) {
      const found = await waitForBrowserSession(
        (expression) => session.evaluate(expression),
        timeoutMs,
        { isActive: () => !closed && !exited },
      )
      if (spawnError) throw new Error(`Chrome failed to start: ${spawnError}`)
      return found
    },
  }

  function close() {
    if (closing) return closing
    closed = true
    closing = (async () => {
      activeBrowsers.delete(child)
      if (child.exitCode === null && child.signalCode === null) {
        // Windows 上 chrome.exe 会带出一串子进程，用 taskkill /T 收干净。
        if (process.platform === "win32" && child.pid) {
          try {
            spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], {
              stdio: "ignore",
              detached: false,
            })
          } catch {}
        }
        try {
          child.kill("SIGTERM")
        } catch {}
        await waitForExit(child, 2000)
      }
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill("SIGKILL")
        } catch {}
        await waitForExit(child, 1000)
      }
      try {
        // Windows 的浏览器子进程可能稍晚释放文件；只删除本次创建的目录。
        await rm(profileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
      } catch {
        // 清理失败不覆盖登录结果；后续登录仍会创建全新的目录。
      }
    })()
    return closing
  }

  return session
}
