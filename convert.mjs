import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const parser = readFileSync(new URL('vendor/Rewrite-Parser.js', import.meta.url));
const pin = 'bf7a27284a64a62c595ac6d54b55d38a152cb95832839d71de5d1942c590ee9d';
if (createHash('sha256').update(parser).digest('hex') !== pin) {
  throw new Error('Script-Hub SHA-256 mismatch');
}
const engine = new vm.Script(parser.toString('utf8'), { filename: 'Rewrite-Parser.js' });
const jobs = JSON.parse(readFileSync(0, 'utf8'));

function convert(job) {
  // All inputs and callbacks are constructed inside the context. No host
  // functions, process, filesystem, runtime fetch or timers enter the VM.
  const context = vm.createContext(Object.create(null), {
    microtaskMode: 'afterEvaluate',
    codeGeneration: { wasm: false },
  });
  const setup = new vm.Script(`
    const input = JSON.parse(${JSON.stringify(JSON.stringify(job))});
    const console = { log() {}, warn() {}, error() {} };
    const setTimeout = () => 1;
    const clearTimeout = () => {};
    const $request = { url: input.request };
    const $environment = { 'surge-version': '6.0.0', 'surge-build': '3500' };
    const $persistentStore = {
      read(key) { return key === '启用插件随机图标' ? '禁用' : null; },
      write() { return true; }
    };
    const $notification = { post() {} };
    let output;
    let missingInput = false;
    const $done = value => { output = value; };
    const $httpClient = {
      get(request, callback) {
        const url = typeof request === 'string' ? request : request.url;
        if (url === input.url || decodeURI(url) === decodeURI(input.url)) {
          callback(null, { status: 200, headers: {} }, input.body);
        } else {
          missingInput = true;
          callback('Network unavailable in offline converter', { status: 404, headers: {} }, '');
        }
      }
    };
  `);
  try {
    setup.runInContext(context, { timeout: 1000 });
    engine.runInContext(context, { timeout: 4000 });
    return JSON.parse(vm.runInContext(`
      JSON.stringify(missingInput ? { error: 'additional-input-required' }
        : output ? (output.response ?? output) : { error: 'no-parser-output' })
    `, context, { timeout: 1000 }));
  } catch {
    return { error: 'parser-exception-or-timeout' };
  }
}

process.on('unhandledRejection', () => { process.exitCode = 1; });
process.stdout.write(JSON.stringify(jobs.map(convert)));
