// Cross-platform Google Home Sign-in - enrollment protocol
// Clean-room zero-dependency Node.js port of tools/macos-sign-in/Enrollment.swift (v1.0.0-beta.11)
// plus CheckCookie / SafariVCRedirect manual callback unwrapping from commit 6f507aa2.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { loadObjCCatalog } from './metadata.mjs';
import { runChallengeIsolated, ChallengeError } from './worker.mjs';

export const INPUT_LIMIT = 2 * 1024 * 1024;
export const APP_CONTEXT_SHA256 = '5eaeb718e37b35df2a5489a62c10ca139260d77e32963cada639c723cd8ea317';
export const ADVICE_ENDPOINT = 'https://oauthaccountmanager.googleapis.com/v1/authadvice';
export const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
export const MEDIATOR_CLIENT_ID = '936475272427.apps.googleusercontent.com';

// Device profile aligned with the bundled Obj-C metadata catalog (matches NativeTests.swift golden fixture).
export const DEFAULT_PROFILE = Object.freeze({
  name: 'iPhone',
  model: 'iPhone17,3',
  version: '26.2',
  build: '23C55',
});

export class SignInFailure extends Error {
  constructor(message) {
    super(message);
    this.name = 'SignInFailure';
  }
}

/**
 * Self-contained proto3 wire encoder/decoder preserving full 64-bit unsigned IDs via BigInt.
 */
export class Wire {
  constructor() {
    this.chunks = [];
  }

  get data() {
    return Buffer.concat(this.chunks);
  }

  varint(value) {
    let v = BigInt.asUintN(64, BigInt(value));
    const out = [];
    while (v >= 128n) {
      out.push(Number((v & 127n) | 128n));
      v >>= 7n;
    }
    out.push(Number(v));
    this.chunks.push(Buffer.from(out));
  }

  integer(field, value) {
    this.varint(BigInt(field) << 3n);
    this.varint(value);
  }

  fixed(field, value) {
    this.varint((BigInt(field) << 3n) | 1n);
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64LE(BigInt.asUintN(64, BigInt(value)), 0);
    this.chunks.push(buf);
  }

  number(field, value) {
    this.varint((BigInt(field) << 3n) | 1n);
    const buf = Buffer.alloc(8);
    buf.writeDoubleLE(value, 0);
    this.chunks.push(buf);
  }

  bytes(field, value) {
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
    this.varint((BigInt(field) << 3n) | 2n);
    this.varint(buf.length);
    this.chunks.push(buf);
  }

  text(field, value) {
    this.bytes(field, Buffer.from(String(value), 'utf8'));
  }

  static read(buf) {
    const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    if (data.length > INPUT_LIMIT) {
      throw new SignInFailure('Envelope too large');
    }
    let offset = 0;
    const result = [];

    const readVarint = () => {
      let value = 0n;
      for (let i = 0; i < 10; i += 1) {
        if (offset >= data.length) {
          throw new SignInFailure('Truncated envelope');
        }
        const b = data[offset++];
        if (i === 9 && b > 1) {
          throw new SignInFailure('Invalid integer');
        }
        value |= BigInt(b & 127) << BigInt(i * 7);
        if ((b & 128) === 0) {
          return value;
        }
      }
      throw new SignInFailure('Invalid integer');
    };

    while (offset < data.length) {
      const tag = readVarint();
      const field = tag >> 3n;
      const wire = Number(tag & 7n);
      if (field <= 0n || field > 536870911n) {
        throw new SignInFailure('Invalid field');
      }
      let integer = 0n;
      let contents = Buffer.alloc(0);

      if (wire === 0) {
        integer = readVarint();
      } else if (wire === 1 || wire === 5) {
        const len = wire === 1 ? 8 : 4;
        if (offset + len > data.length) {
          throw new SignInFailure('Truncated field');
        }
        for (let i = 0; i < len; i += 1) {
          integer |= BigInt(data[offset + i]) << BigInt(i * 8);
        }
        offset += len;
      } else if (wire === 2) {
        const count = readVarint();
        if (count > BigInt(INPUT_LIMIT) || count > BigInt(data.length - offset)) {
          throw new SignInFailure('Invalid length');
        }
        const n = Number(count);
        contents = data.subarray(offset, offset + n);
        offset += n;
      } else {
        throw new SignInFailure('Unsupported wire type');
      }

      if (result.length >= 1024) {
        throw new SignInFailure('Too many envelope fields');
      }
      result.push({ number: Number(field), wire, integer, data: contents });
    }
    return result;
  }
}

export function compressed(data, { inflate = false, gzip = false, limit = INPUT_LIMIT } = {}) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  try {
    if (inflate) {
      return gzip
        ? zlib.gunzipSync(buf, { maxOutputLength: limit })
        : zlib.inflateSync(buf, { maxOutputLength: limit });
    }
    return gzip
      ? zlib.gzipSync(buf, { maxOutputLength: limit })
      : zlib.deflateSync(buf, { maxOutputLength: limit });
  } catch (err) {
    if (err?.code === 'ERR_BUFFER_TOO_LARGE' || /Cannot create a Buffer larger|exceeds/.test(String(err?.message))) {
      throw new SignInFailure('Decompression limit exceeded');
    }
    throw new SignInFailure('Invalid compressed data');
  }
}

// URL-safe base64 keeping '=' padding verbatim (required by iOSGuard envelopes).
export function base64(data) {
  return Buffer.from(data).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
}

// Strict bounded standard/URL-safe base64 decoder.
export function unbase64(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > INPUT_LIMIT * 2) {
    throw new SignInFailure('Encoded value too large');
  }
  const normalized = text.replaceAll('-', '+').replaceAll('_', '/');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) || normalized.length % 4 === 1) {
    throw new SignInFailure('Invalid base64');
  }
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

export function pack(field, data) {
  const inner = new Wire();
  inner.bytes(1, compressed(data));
  inner.bytes(2, Buffer.from([1]));
  const outer = new Wire();
  outer.bytes(field, inner.data);
  return base64(outer.data);
}

export function unpack(text) {
  const outer = Wire.read(unbase64(text));
  const inner = outer.findLast((f) => f.number === 3 && f.wire === 2);
  if (!inner) {
    throw new SignInFailure('Missing envelope');
  }
  const fields = Wire.read(inner.data);
  const formats = [];
  for (const f of fields) {
    if (f.number !== 2) {
      continue;
    }
    if (f.wire === 0) {
      formats.push(f.integer);
    } else if (f.wire === 2) {
      for (const b of f.data) {
        if (b >= 128) {
          throw new SignInFailure('Invalid compression format');
        }
        formats.push(BigInt(b));
      }
    }
  }
  const payload = fields.findLast((f) => f.number === 1 && f.wire === 2);
  if (!formats.includes(1n) || !formats.every((v) => v === 1n || v === 4n) || !payload) {
    throw new SignInFailure('Unsupported envelope');
  }
  return Wire.read(compressed(payload.data, { inflate: true }));
}

export function fieldText(fields, fieldNumber) {
  const entry = fields.findLast((f) => f.number === fieldNumber && f.wire === 2);
  if (!entry) {
    return '';
  }
  return entry.data.toString('utf8');
}

export function loadAppContext(contextPath = new URL('../data/app-context.json', import.meta.url)) {
  const data = fs.readFileSync(contextPath);
  if (
    data.length > 65536 ||
    crypto.createHash('sha256').update(data).digest('hex') !== APP_CONTEXT_SHA256
  ) {
    throw new SignInFailure('Invalid app binding');
  }
  const parsed = JSON.parse(data.toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new SignInFailure('Invalid app binding');
  }
  return parsed;
}

export function validGoogleUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return (
      u.protocol === 'https:' &&
      u.hostname === 'accounts.google.com' &&
      u.username === '' &&
      u.password === '' &&
      (u.port === '' || u.port === '443')
    );
  } catch {
    return false;
  }
}

export function defaultIdentityStorePath() {
  if (process.platform === 'win32') {
    const base = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(base, 'nest-sign-in-xplat', 'installation-identity.json');
  }
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'nest-sign-in-xplat', 'installation-identity.json');
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function loadOrCreateIdentity(storePath = null, { reset = false } = {}) {
  if (storePath && !reset) {
    try {
      const raw = JSON.parse(fs.readFileSync(storePath, 'utf8'));
      if (
        Array.isArray(raw) &&
        raw.length === 2 &&
        typeof raw[0] === 'string' &&
        typeof raw[1] === 'string' &&
        UUID_RE.test(raw[0]) &&
        UUID_RE.test(raw[1])
      ) {
        return { deviceId: raw[0].toUpperCase(), bundleId: raw[1].toUpperCase() };
      }
    } catch {
      // Missing or corrupt store: regenerate cleanly below.
    }
  }
  const identity = {
    deviceId: crypto.randomUUID().toUpperCase(),
    bundleId: crypto.randomUUID().toUpperCase(),
  };
  if (storePath) {
    fs.mkdirSync(path.dirname(storePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(storePath, JSON.stringify([identity.deviceId, identity.bundleId]), { mode: 0o600 });
  }
  return identity;
}

// Google's OAuth errors carry the reason in the body; keep it, it is the only
// signal that distinguishes a bad digest from a bad device identity.
function errorDetailText(parsed) {
  try {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return '';
    const code = typeof parsed.error === 'string' ? parsed.error : '';
    const desc = typeof parsed.error_description === 'string' ? parsed.error_description : '';
    if (!code && !desc) return '';
    return ` [${[code, desc].filter(Boolean).join(': ')}]`;
  } catch {
    return '';
  }
}

async function errorDetail(res) {
  try {
    const text = String(await res.text()).slice(0, 2048);
    return errorDetailText(JSON.parse(text));
  } catch {
    return '';
  }
}

export async function googlePost(endpoint, body, { userAgent, signal, fetchImpl = fetch } = {}) {
  if (![ADVICE_ENDPOINT, TOKEN_ENDPOINT].includes(endpoint)) {
    throw new SignInFailure('Invalid Google endpoint');
  }
  const timeoutSignal = AbortSignal.timeout(20000);
  const combinedSignal = signal ? AbortSignal.any([timeoutSignal, signal]) : timeoutSignal;

  let res;
  try {
    res = await fetchImpl(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: combinedSignal,
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': userAgent,
        'Accept-Language': 'en-US,en;q=0.9',
        // Test the session-association hypothesis: on a Mac,
        // ASWebAuthenticationSession owns the ephemeral browser session that
        // Google bound the code to, so the app can present its cookies. This
        // port cannot, so allow the browser's Cookie header to be replayed.
        ...(process.env.NEST_XPLAT_COOKIE ? { Cookie: process.env.NEST_XPLAT_COOKIE } : {}),
      },
      body: JSON.stringify(body),
    });
  } catch (err) {
    if (signal?.aborted) {
      throw new SignInFailure('Sign-in cancelled');
    }
    throw new SignInFailure('Google request failed; check your connection and start again');
  }

  if (!res.ok) {
    throw new SignInFailure(`Google rejected the request (HTTP ${res.status})${await errorDetail(res)}`);
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > INPUT_LIMIT) {
      throw new SignInFailure('Google response too large');
    }
    chunks.push(chunk);
  }

  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new SignInFailure('Google rejected the request');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.error !== undefined) {
    throw new SignInFailure(`Google rejected the request${errorDetailText(parsed)}`);
  }
  return parsed;
}

/**
 * Extract and validate an authorization code from:
 * - A direct com.google.sso.<client>:/authCallback?code=... URL (strict mode & automatic capture)
 * - Or (when allowUnwrap=true) an intermediate Google CheckCookie / SafariVCRedirect URL or bare code.
 */
export function callbackCode(input, { expectedRedirect, adviceUrl, mediatorClientId = MEDIATOR_CLIENT_ID, clientId, allowUnwrap = false }) {
  let value = typeof input === 'string' ? input.trim() : '';
  if (value.length === 0 || Buffer.byteLength(value, 'utf8') > 32768 || /[\r\n]/.test(value)) {
    throw new SignInFailure('Callback contains no valid authorization code');
  }

  const expected = new URL(expectedRedirect);
  const expectedState = new URL(adviceUrl).searchParams.get('state');

  const isUrl = /^[A-Za-z][A-Za-z0-9+.-]*:\//.test(value);
  if (!isUrl) {
    if (!allowUnwrap) {
      throw new SignInFailure('Callback destination does not match this sign-in attempt');
    }
    if (!/^[^\s]{1,8192}$/.test(value)) {
      throw new SignInFailure('Callback contains no valid authorization code');
    }
    return value;
  }

  let receivedState = null;
  const maxDepth = allowUnwrap ? 5 : 1;

  for (let depth = 0; depth < maxDepth; depth += 1) {
    let url;
    try {
      url = new URL(value);
    } catch {
      throw new SignInFailure('Callback destination does not match this sign-in attempt');
    }

    if (url.searchParams.has('error')) {
      throw new SignInFailure('Callback has no unambiguous authorization code');
    }

    if (
      allowUnwrap &&
      url.origin === 'https://accounts.google.com' &&
      url.username === '' &&
      url.password === '' &&
      /^\/(?:v\d+\/)?signin(?:\/|$)/.test(url.pathname)
    ) {
      throw new SignInFailure(
        'That is still the Google sign-in page, not the final callback URL. Finish signing in, then copy the com.google.sso...:/authCallback URL from DevTools (Network/Console).',
      );
    }

    const states = url.searchParams.getAll('state');
    if (states.length > 1) {
      throw new SignInFailure('Callback has no unambiguous authorization code');
    }
    if (states.length === 1) {
      if (expectedState !== null && states[0] !== expectedState) {
        throw new SignInFailure('Callback state does not match this sign-in attempt');
      }
      receivedState = states[0];
    }

    if (
      url.protocol === expected.protocol &&
      url.host === expected.host &&
      url.pathname === expected.pathname
    ) {
      if (url.username !== '' || url.password !== '' || url.hash !== '') {
        throw new SignInFailure('Callback destination does not match this sign-in attempt');
      }
      const codes = [
        ...url.searchParams.getAll('code'),
        ...url.searchParams.getAll('authorization_code'),
      ];
      if (codes.length !== 1) {
        throw new SignInFailure('Callback has no unambiguous authorization code');
      }
      if (expectedState !== null && receivedState !== expectedState) {
        throw new SignInFailure('Callback state does not match this sign-in attempt');
      }
      const code = codes[0];
      if (code.length === 0 || Buffer.byteLength(code, 'utf8') > 8192 || /\s/.test(code)) {
        throw new SignInFailure('Callback contains no valid authorization code');
      }
      return code;
    }

    if (!allowUnwrap) {
      throw new SignInFailure('Callback destination does not match this sign-in attempt');
    }

    // Safe unwrap of Google's CheckCookie / SafariVCRedirect intermediate hops only.
    if (
      url.origin !== 'https://accounts.google.com' ||
      !['/CheckCookie', '/SafariVCRedirect'].includes(url.pathname) ||
      url.username !== '' ||
      url.password !== ''
    ) {
      throw new SignInFailure('Callback destination does not match this sign-in attempt');
    }
    if (
      (url.searchParams.has('client_id') && url.searchParams.get('client_id') !== mediatorClientId) ||
      (clientId && url.searchParams.has('delegated_client_id') && url.searchParams.get('delegated_client_id') !== clientId)
    ) {
      throw new SignInFailure('Redirect client does not match this sign-in attempt');
    }
    const nextRedirect = url.searchParams.get('redirect_uri');
    if (nextRedirect !== null) {
      const target = new URL(nextRedirect);
      if (target.protocol !== expected.protocol || target.host !== expected.host || target.pathname !== expected.pathname) {
        throw new SignInFailure('Redirect destination does not match this sign-in attempt');
      }
    }
    value = url.pathname === '/CheckCookie'
      ? (url.searchParams.get('continue') ?? nextRedirect ?? '')
      : (nextRedirect ?? '');
    if (!value) {
      throw new SignInFailure('Callback contains no valid authorization code');
    }
  }

  throw new SignInFailure('Too many nested Google redirects; paste the final app callback URL or authorization code');
}

export class Enrollment {
  constructor({
    profile = DEFAULT_PROFILE,
    identityStorePath = null,
    resetIdentity = false,
    safariAuthSession = true,
    appContext = null,
    catalog = null,
    postImpl = googlePost,
    challengeRunner = runChallengeIsolated,
  } = {}) {
    this.profile = profile;
    this.safariAuthSession = Boolean(safariAuthSession);
    this.postImpl = postImpl;
    this.challengeRunner = challengeRunner;

    this.model = appContext ?? loadAppContext();
    this.catalog = catalog ?? loadObjCCatalog();

    const app = this.model?.appInfo;
    const schemes = (app?.CFBundleURLTypes ?? []).flatMap((t) => t?.CFBundleURLSchemes ?? []);
    const scheme = schemes.find((s) => typeof s === 'string' && s.startsWith('com.google.sso.'));
    const pkg = app?.CFBundleIdentifier;
    const shortVer = app?.CFBundleShortVersionString;
    if (!app || !scheme || typeof pkg !== 'string' || typeof shortVer !== 'string') {
      throw new SignInFailure('Invalid app context');
    }

    const suffix = scheme.split('.').at(-1);
    this.app = app;
    this.scheme = scheme;
    this.redirect = `${scheme}:/authCallback`;
    this.client = `${suffix}.apps.googleusercontent.com`;
    this.mediator = MEDIATOR_CLIENT_ID;
    this.userAgent = `${pkg}/${shortVer} iSL/3.4 ${profile.name}/${profile.version} hw/${profile.model.replaceAll(',', '_')} (gzip)`;

    const ids = loadOrCreateIdentity(identityStorePath, { reset: resetIdentity });
    this.deviceId = ids.deviceId;
    this.bundleId = ids.bundleId;
  }

  request(requestId) {
    const wire = new Wire();
    wire.integer(1, 36);
    wire.text(2, this.app.CFBundleVersion ?? '');
    wire.text(3, this.profile.model);
    wire.text(4, this.profile.version);
    wire.number(7, 0.000065);
    wire.integer(8, 16777228);
    wire.number(11, 0.000075);
    wire.integer(12, 8);
    wire.text(13, this.app.CFBundleIdentifier ?? '');
    wire.text(14, this.profile.build);
    wire.fixed(17, requestId);

    return {
      external_browser: true,
      report_user_id: true,
      system_version: this.profile.version,
      app_version: this.app.CFBundleShortVersionString ?? '',
      user_id: [],
      safari_authentication_session: this.safariAuthSession,
      request_trigger: 'ADD_ACCOUNT',
      lib_ver: '3.4',
      package_name: this.app.CFBundleIdentifier ?? '',
      redirect_uri: this.redirect,
      device_name: this.profile.name,
      client_id: this.client,
      mediator_client_id: this.mediator,
      device_id: this.deviceId,
      hl: 'en-US',
      device_model: this.profile.model,
      device_challenge_request: pack(10, wire.data),
    };
  }

  async advice({ signal, maxCatalogRetries = 25, onRetry = null } = {}) {
    const RETRYABLE_CATALOG_CODES = new Set(['UNSUPPORTED_CLASS', 'UNKNOWN_TYPE_ENCODING']);
    let lastError;
    for (let attempt = 1; attempt <= maxCatalogRetries; attempt += 1) {
      const requestId = crypto.randomBytes(8).readBigUInt64LE(0);
      const response = await this.postImpl(ADVICE_ENDPOINT, this.request(requestId), {
        userAgent: this.userAgent,
        signal,
      });
      try {
        const prepared = await this.prepareAdvice(response, requestId);
        return { ...prepared, attempts: attempt };
      } catch (err) {
        if (
          err instanceof ChallengeError &&
          RETRYABLE_CATALOG_CODES.has(err.code) &&
          attempt < maxCatalogRetries
        ) {
          lastError = err;
          if (typeof onRetry === 'function') {
            onRetry(attempt, maxCatalogRetries, err.code);
          }
          await new Promise((resolve) => setTimeout(resolve, 350));
          continue;
        }
        throw err;
      }
    }
    throw lastError;
  }

  async prepareAdvice(response, requestId) {
    const challengeObj = response?.iosguard_challenge;
    const setupEnvelope = challengeObj?.device_challenge_setup;
    const challengeEnvelope = challengeObj?.device_challenge;
    if (typeof setupEnvelope !== 'string' || typeof challengeEnvelope !== 'string') {
      throw new SignInFailure('Google response has no supported device challenge');
    }

    const rawUri = response?.uri;
    let candidateUri = '';
    if (typeof rawUri === 'string') {
      if (validGoogleUrl(rawUri)) {
        // Keep query-parameter percent-encoding (e.g. redirect_uri=...%3Dcode) intact.
        candidateUri = rawUri;
      } else {
        try {
          candidateUri = decodeURIComponent(rawUri);
        } catch {
          candidateUri = '';
        }
      }
    }
    if (!validGoogleUrl(candidateUri)) {
      throw new SignInFailure('Google response has no valid sign-in URL');
    }

    const verifier = response?.code_verifier;
    if (typeof verifier !== 'string' || verifier.length === 0 || Buffer.byteLength(verifier, 'utf8') > 1024) {
      throw new SignInFailure('Google response has no valid PKCE verifier');
    }

    const setupFields = unpack(setupEnvelope);
    const challengeFields = unpack(challengeEnvelope);
    const setupCode = fieldText(setupFields, 1);
    const challengeCode = fieldText(challengeFields, 1);

    let result;
    let mode;
    if (setupCode.length > 0 && challengeCode.length > 0) {
      mode = 'script';
      result = await this.challengeRunner({
        setup: setupCode,
        challenge: challengeCode,
        model: this.model,
        catalog: this.catalog,
        deviceId: this.deviceId,
        bundleId: this.bundleId,
      });
    } else {
      mode = 'immediate';
      result = fieldText(challengeFields, 2);
      if (result.length === 0) {
        throw new SignInFailure('Unsupported challenge format');
      }
    }

    const timings = new Wire();
    timings.number(1, 0.008);
    timings.number(2, 0.07);
    timings.number(3, 0.005);
    timings.number(4, 0.000001);

    const wire = new Wire();
    wire.text(1, result);
    wire.bytes(3, timings.data);
    const challengeIdField = challengeFields.findLast((f) => f.number === 5 && f.wire === 1);
    if (challengeIdField) {
      wire.fixed(6, challengeIdField.integer);
    }
    wire.fixed(7, requestId);

    const packedResponse = pack(5, wire.data);
    // Preserve '=' padding verbatim in fragment; never run through URLSearchParams!
    const baseUrl = candidateUri.split('#')[0];
    const finalUrl = `${baseUrl}#igresponse=${packedResponse}`;

    return {
      url: finalUrl,
      verifier,
      mode,
      scheme: this.scheme,
      redirect: this.redirect,
      deviceId: this.deviceId,
    };
  }

  tokenBody(callbackInput, advice, { allowUnwrap = false } = {}) {
    const code = callbackCode(callbackInput, {
      expectedRedirect: this.redirect,
      adviceUrl: advice.url,
      mediatorClientId: this.mediator,
      clientId: this.client,
      allowUnwrap,
    });
    // The code is the one value that arrives through the OS rather than the
    // network; show it so a mangled callback is visible instead of an opaque 400.
    console.log(`  Code sent: ${code}`);
    console.log(`  Redirect sent: ${this.redirect}?login=code`);
    return {
      client_id: this.mediator,
      code,
      code_verifier: advice.verifier,
      redirect_uri: `${this.redirect}?login=code`,
      grant_type: 'authorization_code',
      scope: process.env.NEST_XPLAT_EXCHANGE_SCOPE || 'https://www.google.com/accounts/OAuthLogin',
    };
  }

  async exchange(callbackInput, advice, { allowUnwrap = false, signal } = {}) {
    const response = await this.postImpl(
      TOKEN_ENDPOINT,
      this.tokenBody(callbackInput, advice, { allowUnwrap }),
      { userAgent: this.userAgent, signal },
    );
    const token = response?.refresh_token;
    if (typeof token !== 'string' || token.length === 0 || Buffer.byteLength(token, 'utf8') > 8192 || /\s/.test(token)) {
      throw new SignInFailure('No valid refresh credential returned');
    }
    return {
      refreshToken: token,
      deviceId: this.deviceId,
    };
  }
}
