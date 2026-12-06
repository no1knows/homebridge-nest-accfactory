// Cross-platform browser launcher & custom URI scheme callback capture.
// Supports:
//   - Windows: ephemeral per-user HKCU\Software\Classes\<scheme> handler (no admin needed)
//     + PowerShell Start-Process via env var (zero cmd.exe escaping issues)
//   - Linux desktop: ephemeral ~/.local/share/applications/*.desktop + xdg-mime + xdg-open
//   - Universal fallback (--manual or simultaneous stdin paste while waiting)

import http from 'node:http';
import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import readline from 'node:readline';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { SignInFailure, validGoogleUrl } from './enrollment.mjs';

const execFileAsync = promisify(execFile);
const SCHEME_RE = /^com\.google\.sso\.[A-Za-z0-9.-]+$/;

// Google's /embedded/setup/v2/safarivc endpoint returns HTTP 400 ("malformed") if the
// browser User-Agent advertises Windows or Linux, expecting macOS or iOS (matching
// Mac Catalyst ASWebAuthenticationSession). Launching Chrome/Edge in an isolated temp
// --user-data-dir with a macOS Chrome User-Agent satisfies safarivc while keeping
// V8, WebAuthn/Passkeys, and Chromium Client Hints 100% consistent.
export const SAFARIVC_COMPAT_USER_AGENT =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36';

function validateLaunchInputs(url, scheme) {
  if (!validGoogleUrl(url)) {
    throw new SignInFailure('Refusing to open non-Google authentication URL');
  }
  if (!SCHEME_RE.test(scheme)) {
    throw new SignInFailure('Invalid callback URI scheme');
  }
}

/**
 * Relay mode: invoked by the OS custom URI scheme handler to forward the callback URL
 * to the waiting parent CLI over localhost with a one-time 256-bit nonce.
 */
export async function sendRelayCallback(portStr, nonce, callbackUrl) {
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SignInFailure('Invalid relay port');
  }
  if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce)) {
    throw new SignInFailure('Invalid relay nonce');
  }
  if (typeof callbackUrl !== 'string' || callbackUrl.length === 0 || callbackUrl.length > 32768) {
    throw new SignInFailure('Invalid relay callback URL');
  }

  const res = await fetch(`http://127.0.0.1:${port}/callback`, {
    method: 'POST',
    signal: AbortSignal.timeout(5000),
    headers: {
      'Content-Type': 'application/json',
      'X-Relay-Nonce': nonce,
    },
    body: JSON.stringify({ callback: callbackUrl }),
  });
  if (!res.ok) {
    throw new SignInFailure(`Relay rejected callback (HTTP ${res.status})`);
  }
}

/**
 * Start a localhost-only nonce-protected HTTP server to receive the OS protocol callback.
 */
async function startLoopbackRelay() {
  const nonce = crypto.randomBytes(32).toString('hex');
  let resolveCallback;
  const callbackPromise = new Promise((resolve) => {
    resolveCallback = resolve;
  });

  const server = http.createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/callback' || req.headers['x-relay-nonce'] !== nonce) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden');
      return;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 65536) {
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (typeof body?.callback === 'string' && body.callback.length > 0 && body.callback.length <= 32768) {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('OK');
          resolveCallback(body.callback);
          return;
        }
      } catch {
        // Invalid payload
      }
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request');
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const address = server.address();
  return {
    port: address.port,
    nonce,
    callbackPromise,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/**
 * Register a temporary per-user Windows protocol handler under HKCU\Software\Classes\<scheme>.
 * No administrator privileges are required. Returns a cleanup function.
 */
async function registerWindowsHandler(scheme, cliEntryPath, port, nonce) {
  const keyBase = `HKCU\\Software\\Classes\\${scheme}`;
  const cmdKey = `${keyBase}\\shell\\open\\command`;
  const nodeExe = process.execPath;
  const commandValue = `"${nodeExe}" "${cliEntryPath}" --relay "${port}" "${nonce}" "%1"`;

  await execFileAsync('reg.exe', ['add', keyBase, '/ve', '/d', 'URL:Nest Sign-In Callback', '/f'], { timeout: 10000 });
  await execFileAsync('reg.exe', ['add', keyBase, '/v', 'URL Protocol', '/d', '', '/f'], { timeout: 10000 });
  await execFileAsync('reg.exe', ['add', cmdKey, '/ve', '/d', commandValue, '/f'], { timeout: 10000 });

  return async () => {
    try {
      await execFileAsync('reg.exe', ['delete', keyBase, '/f'], { timeout: 10000 });
    } catch {
      // Best-effort cleanup
    }
  };
}

/**
 * Register a temporary per-user Linux XDG desktop handler. Returns a cleanup function.
 */
async function registerLinuxHandler(scheme, cliEntryPath, port, nonce) {
  const appsDir = path.join(os.homedir(), '.local', 'share', 'applications');
  await fs.mkdir(appsDir, { recursive: true });
  const desktopName = `nest-sign-in-relay-${process.pid}.desktop`;
  const desktopPath = path.join(appsDir, desktopName);
  const mimeType = `x-scheme-handler/${scheme}`;

  let previousDefault = '';
  try {
    const { stdout } = await execFileAsync('xdg-mime', ['query', 'default', mimeType], { timeout: 5000 });
    previousDefault = stdout.trim();
  } catch {
    // None set
  }

  const escapeExec = (s) => `"${s.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
  const content = [
    '[Desktop Entry]',
    'Type=Application',
    'Name=Nest Sign-In Callback Relay',
    `Exec=${escapeExec(process.execPath)} ${escapeExec(cliEntryPath)} --relay ${port} ${nonce} %u`,
    'Terminal=false',
    'NoDisplay=true',
    `MimeType=${mimeType};`,
    '',
  ].join('\n');

  await fs.writeFile(desktopPath, content, { mode: 0o700 });
  await execFileAsync('xdg-mime', ['default', desktopName, mimeType], { timeout: 10000 });

  return async () => {
    try {
      await fs.rm(desktopPath, { force: true });
    } catch {
      // Ignore
    }
    if (previousDefault) {
      try {
        await execFileAsync('xdg-mime', ['default', previousDefault, mimeType], { timeout: 5000 });
      } catch {
        // Ignore
      }
    }
  };
}

/**
 * Locate an installed Chromium browser (Chrome or Edge) on Windows or Linux so we can
 * launch an isolated --user-data-dir session where --user-agent is guaranteed to apply
 * (even when Chrome/Edge is already open on the desktop).
 */
async function findChromiumExecutable() {
  if (process.platform === 'win32') {
    const envDirs = [
      process.env.ProgramFiles,
      process.env['ProgramFiles(x86)'],
      process.env.LOCALAPPDATA,
    ].filter(Boolean);

    const candidates = [];
    for (const dir of envDirs) {
      candidates.push(path.join(dir, 'Google', 'Chrome', 'Application', 'chrome.exe'));
    }
    for (const dir of envDirs) {
      candidates.push(path.join(dir, 'Microsoft', 'Edge', 'Application', 'msedge.exe'));
    }

    for (const exe of candidates) {
      if (fsSync.existsSync(exe)) {
        return exe;
      }
    }

    // Fallback: query Windows App Paths registry for chrome.exe or msedge.exe
    for (const appName of ['chrome.exe', 'msedge.exe']) {
      for (const hive of ['HKCU', 'HKLM']) {
        try {
          const { stdout } = await execFileAsync(
            'reg.exe',
            ['query', `${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\${appName}`, '/ve'],
            { timeout: 4000 },
          );
          const match = stdout.match(/REG_SZ\s+(.+\.exe)/i);
          const regExe = match?.[1]?.trim()?.replace(/^"|"$/g, '');
          if (regExe && fsSync.existsSync(regExe)) {
            return regExe;
          }
        } catch {
          // Ignore missing registry key
        }
      }
    }
    return null;
  }

  if (process.platform === 'linux') {
    for (const bin of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge']) {
      try {
        const { stdout } = await execFileAsync('which', [bin], { timeout: 3000 });
        const resolved = stdout.trim();
        if (resolved) {
          return resolved;
        }
      } catch {
        // Continue checking
      }
    }
  }

  return null;
}

/**
 * Open a Google sign-in URL in an ephemeral Apple-UA browser session on Windows/Linux
 * (or the native default browser on macOS), returning { opened, browserName, cleanup }.
 */
export async function openSystemBrowser(url) {
  if (!validGoogleUrl(url)) {
    throw new SignInFailure('Refusing to open non-Google authentication URL');
  }

  if (process.platform === 'darwin') {
    await execFileAsync('/usr/bin/open', [url], { timeout: 10000 });
    return { opened: true, browserName: 'macOS default browser', cleanup: async () => {} };
  }

  const canLaunchGui =
    process.platform === 'win32' ||
    (process.platform === 'linux' && Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY));

  if (canLaunchGui) {
    const chromiumExe = await findChromiumExecutable();
    if (chromiumExe) {
      const profileDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nest-signin-browser-'));
      const args = [
        `--user-data-dir=${profileDir}`,
        `--user-agent=${SAFARIVC_COMPAT_USER_AGENT}`,
        // --user-agent rewrites only the legacy string; Chrome deliberately keeps
        // sending real low-entropy client hints, so the wire claimed "macOS Chrome
        // 133" beside "Windows Chrome 158". UACHOverrideBlank is Chromium's
        // documented switch for blanking hints under a command-line UA override.
        '--enable-features=UACHOverrideBlank',
        '--no-first-run',
        '--no-default-browser-check',
        '--new-window',
        url,
      ];
      const child = spawn(chromiumExe, args, { detached: false, stdio: 'ignore' });
      child.on('error', () => {});
      child.unref();

      const cleanup = async () => {
        try {
          if (!child.killed) {
            child.kill();
          }
        } catch {
          // Ignore if already exited
        }
        for (let i = 0; i < 5; i += 1) {
          try {
            await fs.rm(profileDir, { recursive: true, force: true });
            break;
          } catch {
            await new Promise((r) => setTimeout(r, 250));
          }
        }
      };

      return {
        opened: true,
        browserName: `${path.basename(chromiumExe)} (isolated Apple-UA session)`,
        cleanup,
      };
    }
  }

  return { opened: false, browserName: null, cleanup: async () => {} };
}

/**
 * Prompt user for manual paste of callback URL / CheckCookie URL / authorization code.
 */
function promptManualPaste(signal) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      return;
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    const onAbort = () => {
      rl.close();
      reject(new SignInFailure('Sign-in cancelled'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    const ask = () => {
      rl.question('\n(Manual fallback) Paste callback URL or code if browser did not redirect automatically:\n> ', (answer) => {
        const trimmed = answer.trim();
        if (trimmed.length === 0) {
          ask();
          return;
        }
        signal?.removeEventListener('abort', onAbort);
        rl.close();
        resolve(trimmed);
      });
    };
    ask();
  });
}

/**
 * Run browser sign-in and capture the callback URL automatically (Tier 1) or via paste (Tier 2).
 */
export async function captureCallback(advice, { manual = false, noOpen = false, signal, cliEntryPath } = {}) {
  validateLaunchInputs(advice.url, advice.scheme);
  const entryPath = cliEntryPath ?? fileURLToPath(new URL('../nest-sign-in.mjs', import.meta.url));

  const canUseAutoHandler =
    !manual &&
    (process.platform === 'win32' ||
      (process.platform === 'linux' && Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY)));

  let relay = null;
  let cleanupHandler = null;
  let cleanupBrowser = null;

  try {
    if (canUseAutoHandler) {
      relay = await startLoopbackRelay();
      try {
        if (process.platform === 'win32') {
          cleanupHandler = await registerWindowsHandler(advice.scheme, entryPath, relay.port, relay.nonce);
          console.log('Registered temporary per-user Windows URI handler (no admin rights required).');
        } else {
          cleanupHandler = await registerLinuxHandler(advice.scheme, entryPath, relay.port, relay.nonce);
          console.log('Registered temporary per-user Linux XDG URI handler.');
        }
      } catch (err) {
        console.warn(`Automatic URI handler setup unavailable (${err.message}); falling back to manual paste mode.`);
        await relay.close();
        relay = null;
      }
    }

    let opened = false;
    let browserName = null;
    if (!noOpen) {
      try {
        const launch = await openSystemBrowser(advice.url);
        opened = launch.opened;
        browserName = launch.browserName;
        cleanupBrowser = launch.cleanup;
      } catch {
        opened = false;
      }
    }

    if (opened) {
      console.log(`\nOpened Google sign-in in ${browserName}.`);
    } else {
      console.log('\nOpen this URL in a browser configured with a macOS/iOS User-Agent:');
      console.log('  (Important: Google /embedded/setup/v2/safarivc returns HTTP 400 on a Windows/Linux User-Agent.');
      console.log('   In Chrome/Edge DevTools -> Network conditions -> User agent, choose "Safari — Mac" or "Chrome — Mac" first.)');
      console.log(`\n${advice.url}\n`);
    }

    if (relay) {
      console.log('Complete sign-in in the opened window. When prompted "Open URL:Nest Sign-In Callback?", click "Open".');
      console.log('Press Ctrl+C to cancel (temporary URI handler and temp browser profile are cleaned up automatically).');
    } else {
      console.log('Complete sign-in in your browser. After signing in, the browser will attempt to navigate to:');
      console.log(`  ${advice.redirect}?code=...`);
      console.log('Copy that full callback URL (check Browser DevTools -> Network or Console if the address bar hides it)');
      console.log('or copy the intermediate CheckCookie / SafariVCRedirect URL and paste it below.');
    }

    const abortPromise = new Promise((_, reject) => {
      if (signal?.aborted) {
        reject(new SignInFailure('Sign-in cancelled'));
        return;
      }
      signal?.addEventListener('abort', () => reject(new SignInFailure('Sign-in cancelled')), { once: true });
    });

    const timeoutMs = 15 * 60 * 1000;
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new SignInFailure('Authentication session expired')), timeoutMs);
      timer.unref();
    });

    try {
      const racers = [abortPromise, timeoutPromise];
      if (relay) {
        racers.push(relay.callbackPromise.then((cb) => ({ callback: cb, source: 'auto' })));
      }
      if (process.stdin.isTTY) {
        racers.push(promptManualPaste(signal).then((cb) => ({ callback: cb, source: 'manual' })));
      }
      return await Promise.race(racers);
    } finally {
      clearTimeout(timer);
    }
  } finally {
    if (cleanupHandler) {
      await cleanupHandler();
    }
    if (relay) {
      await relay.close();
    }
    if (cleanupBrowser) {
      await cleanupBrowser();
    }
  }
}
