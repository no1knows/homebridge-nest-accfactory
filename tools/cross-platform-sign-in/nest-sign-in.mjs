#!/usr/bin/env node
// Cross-platform Google Home Sign-in CLI (Windows / Linux / macOS)
// Zero-dependency Node.js 22+ port of tools/macos-sign-in for homebridge-nest-accfactory.

import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import {
  Enrollment,
  SignInFailure,
  defaultIdentityStorePath,
} from './src/enrollment.mjs';
import { ChallengeError, runChallengeIsolated } from './src/worker.mjs';
import { loadAppContext } from './src/enrollment.mjs';
import { loadObjCCatalog } from './src/metadata.mjs';
import { captureCallback, sendRelayCallback } from './src/browser.mjs';

function printHelp() {
  console.log(`nest-sign-in-xplat - Cross-platform Google Home SSO Sign-in (Node.js 22+)

Usage:
  node nest-sign-in.mjs [options]

Options:
  --check            Run offline runtime and bridge self-check (no network calls)
  --live-check       Verify authadvice + local iOSGuard challenge against Google (no browser/credentials)
  --manual           Skip OS custom URI handler; print URL and paste callback manually
  --no-open            Do not auto-launch system browser (prints sign-in URL instead)
  --no-safari-session  Set safari_authentication_session=false in authadvice request (default: true)
  --scope <scope>      Override the token-exchange scope (default: OAuthLogin only)
  --safari-session     Explicitly keep safari_authentication_session=true (default)
  --catalog <path>     Optional path to a custom gzipped Obj-C metadata catalog (.json.gz)
  --reset-identity   Generate a fresh Device ID / Bundle ID pair
  --debug            Print intermediate sign-in/callback URLs and exchange parameters
  --help             Show this help message`);
}

async function runOfflineCheck() {
  const model = loadAppContext();
  const catalog = loadObjCCatalog();
  const result = await runChallengeIsolated({
    setup: '',
    challenge: "(function(env){return function(){return String(env.br(0,1,env.br(0,0,'NSThread'),'isMainThread'));};})",
    model,
    catalog,
    deviceId: 'OFFLINE-DEVICE',
    bundleId: 'OFFLINE-CONTAINER',
  });
  if (result !== 'false') {
    throw new SignInFailure('Sign-in runtime must execute off the main thread');
  }
  console.log('Offline check PASSED: pinned app-context, Obj-C metadata catalog, and isolated V8 worker ready. No Google requests made.');
}

async function runLiveAdviceCheck({ safariAuthSession, catalog, signal }) {
  const enrollment = new Enrollment({
    identityStorePath: null,
    safariAuthSession,
    catalog,
  });
  console.log('Contacting Google authadvice endpoint (no account credentials sent)...');
  const advice = await enrollment.advice({
    signal,
    onRetry: (attempt, max, code) => {
      console.log(`  Attempt ${attempt}/${max} hit ${code} in static catalog; requesting fresh challenge...`);
    },
  });
  const hashPreview = advice.url.includes('#igresponse=') ? 'present' : 'missing';
  console.log('Live check PASSED!');
  console.log(`  Attempts needed:  ${advice.attempts}`);
  console.log(`  Challenge mode:   ${advice.mode}`);
  console.log(`  Sign-in origin:   ${new URL(advice.url).origin}`);
  console.log(`  igresponse hash:  ${hashPreview} (${advice.url.split('#igresponse=')[1]?.length ?? 0} chars)`);
  console.log(`  PKCE verifier:    present (${advice.verifier.length} chars)`);
  console.log(`  Callback scheme:  ${advice.scheme}`);
}

async function main() {
  // Handle internal OS URI relay invocation before parseArgs (callback URL may start with dashes/etc.)
  const relayIdx = process.argv.indexOf('--relay');
  if (relayIdx !== -1) {
    const port = process.argv[relayIdx + 1];
    const nonce = process.argv[relayIdx + 2];
    const callbackUrl = process.argv[relayIdx + 3];
    await sendRelayCallback(port, nonce, callbackUrl);
    return;
  }

  const { values } = parseArgs({
    options: {
      help: { type: 'boolean', short: 'h', default: false },
      check: { type: 'boolean', default: false },
      'live-check': { type: 'boolean', default: false },
      manual: { type: 'boolean', default: false },
      'no-open': { type: 'boolean', default: false },
      'safari-session': { type: 'boolean', default: true },
      'no-safari-session': { type: 'boolean', default: false },
      scope: { type: 'string' },
      catalog: { type: 'string' },
      'reset-identity': { type: 'boolean', default: false },
      debug: { type: 'boolean', default: false },
    },
  });

  if (values.help) {
    printHelp();
    return;
  }

  const customCatalog = values.catalog ? loadObjCCatalog(values.catalog, null) : null;

  if (values.check) {
    await runOfflineCheck();
    return;
  }

  const controller = new AbortController();
  const onSigInt = () => controller.abort();
  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigInt);

  const useSafariSession = values['no-safari-session'] ? false : values['safari-session'];
  // The browser flow is authorised with two scopes; the exchange has always sent
  // only the first. Allow overriding it so that can be tested without a rebuild.
  if (values.scope) {
    process.env.NEST_XPLAT_EXCHANGE_SCOPE = values.scope;
  }
  if (values.debug) {
    process.env.NEST_XPLAT_DEBUG = '1';
  }

  try {
    if (values['live-check']) {
      await runLiveAdviceCheck({
        safariAuthSession: useSafariSession,
        catalog: customCatalog,
        signal: controller.signal,
      });
      return;
    }

    const storePath = defaultIdentityStorePath();
    const enrollment = new Enrollment({
      identityStorePath: storePath,
      resetIdentity: values['reset-identity'],
      safariAuthSession: useSafariSession,
      catalog: customCatalog,
    });

    console.log('Preparing Google Home SSO sign-in...');
    const advice = await enrollment.advice({
      signal: controller.signal,
      onRetry: (attempt, max, code) => {
        console.log(`  Attempt ${attempt}/${max} hit ${code} in static catalog; requesting fresh challenge...`);
      },
    });
    console.log(`Device challenge solved locally (mode: ${advice.mode}, attempts: ${advice.attempts}).`);

    const captured = await captureCallback(advice, {
      manual: values.manual,
      noOpen: values['no-open'],
      signal: controller.signal,
    });

    console.log(`\nCallback received (${captured.source} mode). Exchanging authorization code for refresh token...`);
    if (process.env.NEST_XPLAT_DEBUG === '1') {
      console.log(`  Callback URL: ${captured.callback}`);
      console.log(`  Sign-in URL:  ${advice.url}`);
    }
    const result = await enrollment.exchange(captured.callback, advice, {
      allowUnwrap: true,
      signal: controller.signal,
    });

    console.log('\n============================================================');
    console.log('Sign-in complete! Copy these values into Homebridge UI');
    console.log('(Nest Accfactory -> Accounts -> Connect Account -> Google Home):');
    console.log('============================================================');
    console.log(`Refresh token:\n${result.refreshToken}\n`);
    console.log(`Device ID:\n${result.deviceId}`);
    console.log('============================================================');
    console.log('(Not saved to disk. Keep your Refresh token private.)');
  } finally {
    process.off('SIGINT', onSigInt);
    process.off('SIGTERM', onSigInt);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    if (err instanceof SignInFailure || err instanceof ChallengeError) {
      console.error(`Error: ${err.message}`);
    } else {
      console.error(`Error: ${err?.message ?? 'Sign-in failed'}`);
    }
    process.exitCode = 1;
  });
}
