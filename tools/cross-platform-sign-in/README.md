# `nest-sign-in-xplat` (Cross-Platform Google Home SSO Sign-In)

Zero-dependency **Node.js 22+** cross-platform port of `tools/macos-sign-in` from `n0rt0nthec4t/homebridge-nest-accfactory` (`v1.0.0-beta.11`) for **Windows, Linux, and macOS**.

Runs Google's iOSGuard enrollment challenge inside an isolated V8 `worker_threads` + `vm` sandbox, launches your **real system browser** (preserving Passkeys and avoiding headless browser blocks), captures the `com.google.sso.<client>:/authCallback` redirect via a temporary per-user OS URI handler (with manual copy-paste fallback), and prints the **Refresh token** and **Device ID** needed for `homebridge-nest-accfactory`'s **Google Home** account setup.

> **Important: the sign-in must happen in a cookieless session.** A normal signed-in
> browser session will complete the whole flow - challenge accepted, sign-in page
> renders, 2FA passes, code delivered clean - and then the token exchange fails with
> `invalid_grant`. Starting from a clean session makes the same flow succeed. The
> script's own isolated browser profile satisfies this; if you open the sign-in URL in
> your own browser instead, use a **private window**. This mirrors
> `prefersEphemeralWebBrowserSession = true` on the macOS tool, which is why the macOS
> path works and a normal signed-in browser session does not.

---

## Requirements

- **Node.js 22, 24, or 26** (zero `npm install` needed - uses only Node.js built-in modules).
- Windows 10/11, Linux desktop, headless Linux/SSH, or macOS.
- Your personal Google account with access to your Google Home devices.

---

## Quick Start on Windows 10 / 11

1. Extract `nest-sign-in-xplat.zip` to a local folder (for example, `C:\Users\<you>\nest-sign-in-xplat`).
2. Open **PowerShell** or **Windows Terminal** in that folder.
3. *(Optional)* Run the offline & live pre-flight checks (zero credentials sent):
   ```powershell
   node --test .\test\sign-in.test.mjs
   node .\nest-sign-in.mjs --check
   node .\nest-sign-in.mjs --live-check
   ```
4. Run the interactive sign-in:
   ```powershell
   node .\nest-sign-in.mjs
   ```
   - The script automatically registers a temporary per-user URI handler under `HKCU\Software\Classes\com.google.sso....` (no Administrator / UAC prompt required) and launches an isolated Chrome/Edge window with a macOS `User-Agent` (required because Google's `/embedded/setup/v2/safarivc` endpoint returns `HTTP 400` if opened with a Windows/Linux `User-Agent`). The isolated profile is also what makes the exchange succeed - see the cookieless-session note at the top of this file.
   - Sign in with your Google account (password / 2FA / passkey).
   - When the browser prompts **"Open URL:Nest Sign-In Callback?"** (or **"Open"**), click **Open**.
   - The terminal immediately removes the temporary Registry key, closes and deletes the temporary browser profile, exchanges the OAuth code for your persistent token, and prints:
     - **Refresh token**
     - **Device ID**

### If Your Browser Does Not Show the "Open" Prompt (Manual Fallback)
You do not even need to restart the script - the terminal stays ready for manual paste while waiting:
- Open browser **DevTools** (`F12`) -> **Console** or **Network** tab before submitting the final sign-in click.
- Copy the attempted `com.google.sso.498579633514-hhlrn8mcjv1427j0s19dgfoe5cqaba4l:/authCallback?code=...` URL (or an intermediate `https://accounts.google.com/CheckCookie?...` / `/SafariVCRedirect?...` URL).
- Paste that single-line URL directly into the waiting PowerShell window and press **Enter**.
- You can also force manual mode upfront with `node .\nest-sign-in.mjs --manual` or test with `--safari-session` if Google routes through SafariVCRedirect.

---

## Using the Credentials in Homebridge Safely (Zero Impact on Live Devices)

If you want to capture a **HomeGraph support dump** for `#363` without disturbing your live `NestAccfactory-FT` child bridge or Home Assistant automations:
1. Do **not** overwrite your existing `Google (Nest)` account in `NestAccfactory-FT`.
2. Add a temporary, unpaired second `NestAccfactory` child bridge (or test via **Accounts -> Connect Account -> Google Home -> Check connection**), enable **Use HomeGraph API (experimental)** and `supportDump: true`, pull the dump, and remove the temporary bridge right afterwards.
3. Ahead of **25 January 2027**, you can switch your main account over to **Google Home** (leaving **Use HomeGraph API** unchecked to keep using the Protobuf API with your new SSO Refresh Token + Device ID).

---

## CLI Options

| Flag | Purpose |
| --- | --- |
| `--check` | Offline check of pinned `app-context.json`, Obj-C metadata catalog, and V8 worker (no network) |
| `--live-check` | Live unauthenticated check against Google `authadvice` + local iOSGuard solver (no credentials) |
| `--manual` | Skip OS URI scheme registration; print URL and paste callback manually |
| `--no-open` | Print the sign-in URL without auto-launching the browser (requires macOS/iOS User-Agent in DevTools) |
| `--no-safari-session` | Send `safari_authentication_session: false` in `authadvice` (default is `true`, matching upstream) |
| `--catalog <path>` | Supply a custom gzipped Obj-C metadata snapshot (e.g. a full Mac Catalyst dump) |
| `--reset-identity` | Generate a fresh Device ID / Bundle ID pair |

---

## Notes & Security Hygiene

- **No credentials saved to disk:** Only the generated anonymous UUID pair (`deviceId`, `bundleId`) is stored in `%APPDATA%\nest-sign-in-xplat\installation-identity.json` (or `~/.config/nest-sign-in-xplat/` on Linux). Refresh tokens are printed to stdout only.
- **Static Obj-C metadata catalog:** Because Windows and Linux lack Apple's Objective-C runtime, `data/objc-catalog.json.gz` is the 10-framework snapshot from public commit `6f507aa2`, and it is the catalog Google accepts. If Google's dynamic iOSGuard challenge samples a class outside those 10 frameworks (`UNSUPPORTED_CLASS` / `UNKNOWN_TYPE_ENCODING`), the CLI automatically requests a fresh challenge (up to 25 bounded retries, typically succeeding in 1 to 5 seconds).
  A complete live snapshot (`data/objc-catalog-full.json.gz`, 610 images / 61,003 classes / 1,005,403 methods, provenance in `data/objc-catalog-full.provenance.txt`) was captured from the real Catalyst worker on a macOS GitHub Actions runner and answers every challenge on the first attempt — but Google **rejects** its answer at the device gate ("Google can't confirm that it's safe"), while the 10-framework sample passes that gate and completes the browser sign-in. So the digest is verified server-side, and the real helper's process evidently sees a much smaller runtime view at challenge time than a fully-loaded Catalyst process does. Keep the small catalog as the default; the full capture is kept for reference.
