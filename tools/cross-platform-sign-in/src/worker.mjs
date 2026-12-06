// Cross-platform Google Home Sign-in - isolated challenge worker
// Runs Google's iOSGuard JavaScript challenge inside an isolated worker_thread
// and disposable V8 vm.Context with strict execution time and memory bounds.

import fs from 'node:fs';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { StaticRuntimeMetadata } from './metadata.mjs';

const INPUT_LIMIT = 2 * 1024 * 1024;
const VM_TIMEOUT_MS = 8000;
const WORKER_TIMEOUT_MS = 15000;

const FAILURE_LABELS = Object.freeze({
  UNSUPPORTED_CLASS: 'Unsupported runtime class',
  UNSUPPORTED_SELECTOR: 'Unsupported runtime selector',
  UNSUPPORTED_SYMBOL: 'Unsupported runtime symbol',
  UNSUPPORTED_MEMORY_READ: 'Unsupported memory read',
  UNKNOWN_TYPE_ENCODING: 'Unknown type encoding',
});

export class ChallengeError extends Error {
  constructor(message, code = 'CHALLENGE_FAILED') {
    super(message);
    this.name = 'ChallengeError';
    this.code = code;
  }
}

// Guest-realm factory for the simulated Objective-C JSExport IGDJavaScriptEnv object.
// Installed inside the disposable VM context before challenge.js executes, then deleted
// by challenge.js itself before untrusted setup/challenge code runs.
const NATIVE_ENV_SHIM = `
(function () {
  globalThis.console = Object.freeze({ log() {}, warn() {}, error() {} });
  globalThis.WebAssembly = undefined;

  globalThis.nativeEnvironment = function makeNativeEnvironment(dispatch) {
    const proto = Object.create(Object.prototype);
    Object.defineProperty(proto, Symbol.toStringTag, {
      value: 'IGDJavaScriptEnv',
      configurable: true,
    });
    const env = Object.create(proto);

    const holders = {
      br(...args) {
        if (this !== env) {
          throw new TypeError('self type check failed for Objective-C instance method');
        }
        return dispatch(...args);
      },
      setPairID() {
        if (this !== env) {
          throw new TypeError('self type check failed for Objective-C instance method');
        }
      },
    };

    const wrapNative = (fn) => {
      Object.defineProperties(fn, {
        name: { value: '', configurable: true },
        length: { value: 0, configurable: true },
        __objC_native_function: { value: true },
      });
      // Per ES2020 20.2.3.5, Function.prototype.toString on a callable Proxy
      // returns "function () { [native code] }".
      return new Proxy(fn, {
        apply(target, thisArg, argArray) {
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    };

    Object.defineProperties(env, {
      br: { value: wrapNative(holders.br), enumerable: true, configurable: true },
      setPairID: { value: wrapNative(holders.setPairID), enumerable: true, configurable: true },
    });
    return env;
  };
})();
`;

/**
 * Execute one challenge inside a disposable V8 vm.Context (runs inside worker thread).
 */
export function executeChallengeInRealm({ setup, challenge, model, catalog, deviceId, bundleId, isMainThreadFlag = false }) {
  if (
    typeof setup !== 'string' ||
    typeof challenge !== 'string' ||
    Buffer.byteLength(setup, 'utf8') + Buffer.byteLength(challenge, 'utf8') > INPUT_LIMIT
  ) {
    throw new ChallengeError('Challenge input too large', 'INPUT_TOO_LARGE');
  }

  const metadata = new StaticRuntimeMetadata(catalog);
  const challengeSource = fs.readFileSync(new URL('./challenge.js', import.meta.url), 'utf8');

  let nativeFailureMessage;
  let nativeFailureCode;

  const nativeReflection = (text) => {
    try {
      return metadata.query(text);
    } catch {
      nativeFailureMessage = 'Runtime metadata query failed';
      nativeFailureCode = 'METADATA_QUERY_FAILED';
      return 'null';
    }
  };

  const nativeGzip = (base64Text) => {
    try {
      if (typeof base64Text !== 'string' || base64Text.length > INPUT_LIMIT * 2) {
        throw new Error('Gzip input limit exceeded');
      }
      const raw = Buffer.from(base64Text, 'base64');
      return zlib.gzipSync(raw, { maxOutputLength: INPUT_LIMIT }).toString('base64');
    } catch {
      nativeFailureMessage = 'Challenge compression failed';
      nativeFailureCode = 'GZIP_FAILED';
      return '';
    }
  };

  const nativeFailure = (code) => {
    nativeFailureCode = typeof code === 'string' ? code : 'BRIDGE_FAILED';
    nativeFailureMessage = FAILURE_LABELS[nativeFailureCode] ?? 'Challenge bridge failed';
  };

  const context = vm.createContext(
    {
      nativeReflection,
      nativeGzip,
      nativeFailure,
    },
    {
      microtaskMode: 'afterEvaluate',
      codeGeneration: { strings: true, wasm: false },
    },
  );

  // Supply bounded vm.runInContext evaluator so setup/challenge scripts execute with
  // exact V8 filenames expected by challenge.js's Error.prepareStackTrace Safari shim.
  const vmExecute = (setupCode, challengeCode) => {
    if (setupCode.length > 0) {
      vm.runInContext(setupCode, context, {
        filename: 'device_challenge_setup.vm',
        timeout: VM_TIMEOUT_MS,
      });
    }
    const factory = vm.runInContext(challengeCode, context, {
      filename: 'device_challenge.vm',
      timeout: VM_TIMEOUT_MS,
    });
    if (typeof factory !== 'function') {
      throw new Error('Challenge is not callable');
    }
    Object.defineProperty(context, '__challengeFunction', {
      value: factory,
      configurable: true,
    });
    try {
      return vm.runInContext(
        '(function __executeChallenge() { return __challengeFunction(__createEnvironment())({}); })()',
        context,
        {
          filename: 'local-challenge-execution.vm',
          timeout: VM_TIMEOUT_MS,
        },
      );
    } finally {
      delete context.__challengeFunction;
    }
  };

  context.__vmExecute = vmExecute;

  try {
    vm.runInContext(NATIVE_ENV_SHIM, context, {
      filename: 'native-env-shim.vm',
      timeout: 2000,
    });
    vm.runInContext(challengeSource, context, {
      filename: 'challenge-bridge.vm',
      timeout: 2000,
    });

    const runChallenge = context.runChallenge;
    delete context.runChallenge;
    if (typeof runChallenge !== 'function') {
      throw new ChallengeError('Challenge environment failed', 'ENV_FAILED');
    }

    const result = runChallenge({
      setup,
      challenge,
      model,
      deviceId,
      bundleInstanceId: bundleId,
      isMainThread: isMainThreadFlag,
    });

    if (
      nativeFailureMessage !== undefined ||
      typeof result !== 'string' ||
      result.length === 0 ||
      Buffer.byteLength(result, 'utf8') > INPUT_LIMIT
    ) {
      throw new ChallengeError(
        nativeFailureMessage ?? 'Challenge execution failed or expired',
        nativeFailureCode ?? 'CHALLENGE_FAILED',
      );
    }
    return result;
  } catch (err) {
    if (err instanceof ChallengeError) {
      throw err;
    }
    // Never leak guest exceptions or stack frames (they may contain remote payload data).
    throw new ChallengeError(
      nativeFailureMessage ?? 'Challenge execution failed or expired',
      nativeFailureCode ?? 'CHALLENGE_FAILED',
    );
  }
}

/**
 * Spawn an isolated worker_thread to solve one challenge with memory and wall-clock limits.
 */
export async function runChallengeIsolated(params) {
  const { setup, challenge } = params;
  if (
    typeof setup !== 'string' ||
    typeof challenge !== 'string' ||
    Buffer.byteLength(setup, 'utf8') + Buffer.byteLength(challenge, 'utf8') > INPUT_LIMIT
  ) {
    throw new ChallengeError('Challenge input too large', 'INPUT_TOO_LARGE');
  }

  const worker = new Worker(new URL(import.meta.url), {
    execArgv: [],
    env: {},
    resourceLimits: { maxOldGenerationSizeMb: 1024 },
    workerData: params,
  });

  let timer;
  try {
    return await new Promise((resolve, reject) => {
      let settled = false;
      const done = (err, value) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        if (err) {
          reject(err);
        } else {
          resolve(value);
        }
      };

      timer = setTimeout(() => {
        done(new ChallengeError('Challenge execution failed or expired', 'WORKER_TIMEOUT'));
      }, WORKER_TIMEOUT_MS);

      worker.once('error', () => {
        done(new ChallengeError('Challenge execution failed or expired', 'WORKER_FAILED'));
      });
      worker.once('exit', () => {
        done(new ChallengeError('Challenge execution failed or expired', 'WORKER_FAILED'));
      });
      worker.once('message', (msg) => {
        if (msg?.ok === true && typeof msg.result === 'string' && msg.result.length > 0 && Buffer.byteLength(msg.result, 'utf8') <= INPUT_LIMIT) {
          done(null, msg.result);
        } else {
          done(new ChallengeError(msg?.message ?? 'Challenge execution failed or expired', msg?.code ?? 'CHALLENGE_FAILED'));
        }
      });
    });
  } finally {
    clearTimeout(timer);
    await worker.terminate().catch(() => {});
  }
}

if (!isMainThread) {
  try {
    const result = executeChallengeInRealm({
      ...workerData,
      isMainThreadFlag: false,
    });
    parentPort.postMessage({ ok: true, result });
  } catch (err) {
    parentPort.postMessage({
      ok: false,
      message: err instanceof ChallengeError ? err.message : 'Challenge execution failed or expired',
      code: err instanceof ChallengeError ? err.code : 'WORKER_FAILED',
    });
  }
}
