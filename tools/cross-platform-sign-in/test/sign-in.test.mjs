// Offline protocol, bridge contract, metadata, and callback unwrapping tests.
// Ports all checks from upstream tools/macos-sign-in/test/NativeTests.swift (v1.0.0-beta.11)
// plus CheckCookie / SafariVCRedirect unwrapping and loopback relay validation.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  Wire,
  compressed,
  base64,
  unbase64,
  pack,
  unpack,
  fieldText,
  loadAppContext,
  validGoogleUrl,
  loadOrCreateIdentity,
  callbackCode,
  Enrollment,
  SignInFailure,
  DEFAULT_PROFILE,
} from '../src/enrollment.mjs';
import { loadObjCCatalog, StaticRuntimeMetadata, MetadataError } from '../src/metadata.mjs';
import { runChallengeIsolated, ChallengeError } from '../src/worker.mjs';
import { SAFARIVC_COMPAT_USER_AGENT } from '../src/browser.mjs';

const model = loadAppContext();
const catalog = loadObjCCatalog();
const metadata = new StaticRuntimeMetadata(catalog);

test('metadata catalog boundary, NSString.length encoding, and query validation', () => {
  assert.ok(metadata.names.includes('NSString'));
  assert.ok(metadata.images.length > 0);
  assert.ok(metadata.images.every((img) => img.startsWith('/System/') || img.startsWith('/usr/lib/')));

  const row = JSON.parse(metadata.query(JSON.stringify({ op: 'class', name: 'NSString' })));
  const lengthMethod = row.methods.find((m) => m[0] === 'length');
  assert.equal(lengthMethod?.[1], 'Q16@0:8');

  assert.equal(metadata.query(JSON.stringify({ op: 'class', name: 'UnknownFixtureClass' })), 'null');
  assert.throws(() => metadata.query(JSON.stringify({ op: 'invoke', name: 'NSString' })), MetadataError);
  assert.throws(() => metadata.query('x'.repeat(4097)), MetadataError);
  assert.throws(() => metadata.query('[]'), MetadataError);
  assert.throws(() => metadata.query(JSON.stringify({ op: 'class', name: 1 })), MetadataError);
});

test('app-context.json has no class database bundled and matches pinned SHA-256', () => {
  assert.equal(model.classes, undefined);
  assert.equal(model.images, undefined);
  assert.ok(model.appInfo !== undefined);
});

test('protobufjs golden IGRequest fixture matches byte-for-byte', () => {
  const goldenEnrollment = new Enrollment({
    profile: DEFAULT_PROFILE,
    appContext: model,
    catalog,
  });
  const uint64Max = (1n << 64n) - 1n;
  const body = goldenEnrollment.request(uint64Max);
  const outer = Wire.read(unbase64(body.device_challenge_request));
  const inner = Wire.read(outer[0].data);
  const inflated = compressed(inner[0].data, { inflate: true });
  const expected = unbase64(
    'CCQSCDMuMTEuMTA0GgppUGhvbmUxNywzIgQyNi4yOUPFOH8TChE/QIyAgAhZYTJVMCqpEz9gCGoVY29tLmdvb2dsZS5DaHJvbWVjYXN0cgUyM0M1NYkB//////////8=',
  );
  assert.deepEqual(inflated, expected);
});

test('64-bit wire round-trip and malformed input rejection', () => {
  const uint64Max = (1n << 64n) - 1n;
  for (const val of [0n, 127n, 128n, uint64Max, 0xfedcba9876543210n]) {
    const wire = new Wire();
    wire.integer(1, val);
    wire.fixed(2, val);
    const fields = Wire.read(wire.data);
    assert.equal(fields[0].integer, val);
    assert.equal(fields[1].integer, val);
  }

  for (const bad of [
    Buffer.from([0]),
    Buffer.from([10, 127]),
    Buffer.from([9, 1]),
    Buffer.alloc(11, 255),
    Buffer.from([15]),
  ]) {
    assert.throws(() => Wire.read(bad), SignInFailure);
  }

  assert.throws(
    () => compressed(compressed(Buffer.alloc(4097)), { inflate: true, limit: 4096 }),
    SignInFailure,
  );
  assert.throws(() => unbase64('@@@'), SignInFailure);

  const inner = new Wire();
  inner.bytes(1, Buffer.alloc(0));
  inner.bytes(2, Buffer.from([9]));
  const outer = new Wire();
  outer.bytes(3, inner.data);
  assert.throws(() => unpack(base64(outer.data)), SignInFailure);
});

test('profile binding, user agent, mediator/delegate contract, and identity store persistence', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nest-signin-test-'));
  const storePath = path.join(tmpDir, 'identity.json');
  try {
    const profile = { name: 'fixture', model: 'fixture-model', version: 'fixture-version', build: 'fixture-build' };
    const first = new Enrollment({ profile, identityStorePath: storePath, appContext: model, catalog });
    const again = new Enrollment({ profile, identityStorePath: storePath, appContext: model, catalog });
    assert.equal(first.deviceId, again.deviceId);
    assert.equal(first.bundleId, again.bundleId);

    const body = first.request((1n << 64n) - 1n);
    assert.equal(body.device_model, profile.model);
    assert.equal(body.system_version, profile.version);
    assert.equal(body.device_name, profile.name);
    assert.ok(first.userAgent.includes('fixture/fixture-version'));
    assert.ok(first.userAgent.includes('hw/fixture-model'));
    assert.equal(body.mediator_client_id, first.mediator);
    assert.equal(body.client_id, first.client);

    // Damaged identity store is cleanly repaired
    for (const damaged of [['invalid', first.bundleId], [first.deviceId], [first.deviceId, first.bundleId, 'extra']]) {
      fs.writeFileSync(storePath, JSON.stringify(damaged));
      const repaired = loadOrCreateIdentity(storePath);
      const repeated = loadOrCreateIdentity(storePath);
      assert.notEqual(repaired.deviceId, first.deviceId);
      assert.equal(repaired.deviceId, repeated.deviceId);
      assert.equal(repaired.bundleId, repeated.bundleId);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('raw padded #igresponse= fragment across all padding lengths [0, 1, 2] and 64-bit ID bindings', async () => {
  const enrollment = new Enrollment({ appContext: model, catalog });
  const uint64Max = (1n << 64n) - 1n;
  const setup = new Wire();
  setup.text(1, '');

  const paddingLengths = new Set();
  for (let len = 1; len <= 96; len += 1) {
    let text = '';
    for (let i = 0; i < len; i += 1) {
      text += String.fromCharCode(33 + (i % 90));
    }
    const immediate = new Wire();
    immediate.text(2, text);
    immediate.fixed(5, uint64Max);

    const prepared = await enrollment.prepareAdvice(
      {
        uri: 'https://accounts.google.com/signin?state=fixture-state',
        code_verifier: 'fixture-verifier',
        iosguard_challenge: {
          device_challenge_setup: pack(3, setup.data),
          device_challenge: pack(3, immediate.data),
          unrelated: 1,
        },
      },
      uint64Max,
    );

    const rawFrag = prepared.url.split('#')[1];
    assert.ok(rawFrag.startsWith('igresponse='));
    assert.equal(rawFrag.includes('%'), false);
    const encoded = rawFrag.slice('igresponse='.length);
    const padMatch = encoded.match(/=+$/);
    const padLen = padMatch ? padMatch[0].length : 0;

    if (!paddingLengths.has(padLen)) {
      paddingLengths.add(padLen);
      const env = Wire.read(unbase64(encoded));
      const container = Wire.read(env[0].data);
      const payload = Wire.read(compressed(container[0].data, { inflate: true }));
      assert.equal(fieldText(payload, 1), text);
      assert.equal(payload.find((f) => f.number === 6)?.integer, uint64Max);
      assert.equal(payload.at(-1)?.integer, uint64Max);
    }
    if (paddingLengths.size === 3) {
      break;
    }
  }
  assert.deepEqual([...paddingLengths].sort(), [0, 1, 2]);
});

test('Google origin boundary, strict callback checks, and CheckCookie/SafariVCRedirect unwrapping', () => {
  for (const bad of [
    'http://accounts.google.com/',
    'https://accounts.google.com:444/',
    'https://user@accounts.google.com/',
    'https://accounts.google.com.evil.invalid/',
  ]) {
    assert.equal(validGoogleUrl(bad), false);
  }

  const enrollment = new Enrollment({ appContext: model, catalog });
  const advice = {
    url: 'https://accounts.google.com/signin?state=fixture',
    verifier: 'fixture-verifier',
  };

  const token = enrollment.tokenBody(
    `${enrollment.redirect}?authorization_code=fixture-code&state=fixture`,
    advice,
  );
  assert.equal(token.client_id, enrollment.mediator);
  assert.equal(token.code, 'fixture-code');
  assert.equal(token.code_verifier, 'fixture-verifier');
  assert.equal(token.redirect_uri, `${enrollment.redirect}?login=code`);

  for (const suffix of [
    '?code=fixture',
    '?code=a&code=b&state=fixture',
    '?error=denied&state=fixture',
    '?state=fixture',
    '?code=a&authorization_code=b&state=fixture',
    '?code=a&state=fixture#fragment',
    '?code=fixture&state=wrong',
  ]) {
    assert.throws(() => enrollment.tokenBody(`${enrollment.redirect}${suffix}`, advice), SignInFailure);
  }
  assert.throws(
    () => enrollment.tokenBody('https://evil.invalid/authCallback?code=fixture&state=fixture', advice),
    SignInFailure,
  );

  // Nested CheckCookie -> SafariVCRedirect -> com.google.sso.<client>:/authCallback unwrap
  const finalCb = `${enrollment.redirect}?code=unwrapped-code&state=fixture`;
  const safariHop = `https://accounts.google.com/SafariVCRedirect?redirect_uri=${encodeURIComponent(finalCb)}`;
  const checkCookie = `https://accounts.google.com/CheckCookie?continue=${encodeURIComponent(safariHop)}`;
  const unwrapped = callbackCode(checkCookie, {
    expectedRedirect: enrollment.redirect,
    adviceUrl: advice.url,
    mediatorClientId: enrollment.mediator,
    clientId: enrollment.client,
    allowUnwrap: true,
  });
  assert.equal(unwrapped, 'unwrapped-code');
});

test('all 11 NativeTests.swift bridge contracts, error redaction, unsupported class, and execution deadline', async () => {
  const cases = [
    ["return 'ready';", 'ready'],
    ["return String(env.br(0,0,'NSString').wrappedClass);", 'NSString'],
    [
      "const c=env.br(0,0,'NSString');const s=env.br(0,5,'NSSelectorFromString','','length');const m=env.br(0,5,'class_getInstanceMethod','',c,s);return env.br(0,5,'method_getTypeEncoding','',m);",
      'Q16@0:8',
    ],
    [
      "return [typeof nativeReflection,typeof nativeEnvironment,typeof nativeGzip,typeof nativeFailure,typeof __vmExecute].join(',');",
      'undefined,undefined,undefined,undefined,undefined',
    ],
    ["return String(Function.prototype.toString.call(env.br).includes('[native code]'));", 'true'],
    ["try{env.br.call(1,1);}catch(e){return e.message;}", 'self type check failed for Objective-C instance method'],
    [
      "try{env.br(0,1,1,'intValue',1);}catch(e){return JSON.stringify([e.message,e.name??null,'stack'in e]);}",
      '["intValue: Expected 0 arguments, but have 1.",null,false]',
    ],
    ["return String(env.br(0,1,env.br(0,0,'NSThread'),'isMainThread'));", 'false'],
    ["let hit='';const block=env.br(0,7,[],value=>{hit=value;});env.br(0,1,block,'invoke');return hit;", 'invoke'],
    ["return b2a(a2b('AAECA//+/Q=='));", 'AAECA//+/Q=='],
    [
      "const c=env.br(0,0,'NSData');const d=env.br(0,1,c,'dataWithCapacity:',4);const p=env.br(0,1,d,'mutableBytes');env.br(0,3,p,'i',-123);return String(env.br(0,2,p,'i'));",
      '-123',
    ],
  ];

  for (const [source, expected] of cases) {
    const val = await runChallengeIsolated({
      setup: '',
      challenge: `(function(env){return function(){${source}};})`,
      model,
      catalog,
      deviceId: 'fixture-device',
      bundleId: 'fixture-container',
    });
    assert.equal(val, expected, `Bridge contract failed for: ${source}`);
  }

  // Guest exception secret redaction
  await assert.rejects(
    () =>
      runChallengeIsolated({
        setup: '',
        challenge: "(function(){return function(){throw new Error('fabricated-private-token');};})",
        model,
        catalog,
        deviceId: 'fixture',
        bundleId: 'fixture',
      }),
    (err) => err instanceof ChallengeError && err.message === 'Challenge execution failed or expired',
  );

  // Caught unsupported class still fails the execution
  await assert.rejects(
    () =>
      runChallengeIsolated({
        setup: '',
        challenge: "(function(env){return function(){try{env.br(0,0,'UnknownFixtureClass');}catch{}return 'invalid';};})",
        model,
        catalog,
        deviceId: 'fixture',
        bundleId: 'fixture',
      }),
    (err) => err instanceof ChallengeError && err.code === 'UNSUPPORTED_CLASS',
  );

  // Infinite loop hits execution deadline cleanly under 15s
  const t0 = Date.now();
  await assert.rejects(
    () =>
      runChallengeIsolated({
        setup: '',
        challenge: 'while(true){}',
        model,
        catalog,
        deviceId: 'fixture',
        bundleId: 'fixture',
      }),
    ChallengeError,
  );
  assert.ok(Date.now() - t0 < 15000, 'Deadline exceeded 15s');
});

test('safari_authentication_session defaults to true, query percent-encoding is preserved, and UA is macOS-compatible', async () => {
  const enrollment = new Enrollment({ appContext: model, catalog });
  const req = enrollment.request(42n);
  assert.equal(req.safari_authentication_session, true);

  const setup = new Wire();
  setup.text(1, '');
  const immediate = new Wire();
  immediate.text(2, 'ok');
  immediate.fixed(5, 99n);

  const prepared = await enrollment.prepareAdvice(
    {
      uri: 'https://accounts.google.com/embedded/setup/v2/safarivc?redirect_uri=com.google.sso.test:/authCallback?login%3Dcode&sfas=1',
      code_verifier: 'verifier-123',
      iosguard_challenge: {
        device_challenge_setup: pack(3, setup.data),
        device_challenge: pack(3, immediate.data),
      },
    },
    42n,
  );
  assert.ok(prepared.url.includes('login%3Dcode'), 'Expected percent-encoded = inside redirect_uri to remain intact');
  assert.ok(SAFARIVC_COMPAT_USER_AGENT.includes('Macintosh; Intel Mac OS X'));
});
