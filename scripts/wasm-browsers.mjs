// Runs the WASM binding's tests inside real headless browsers.
//   node scripts/wasm-browsers.mjs firefox [chrome] [edge] [safari]
// Firefox and Chrome use the WebDriver that wasm-pack provides; Edge needs `msedgedriver`
// (matching the installed Edge) on PATH and runs through the Chromium WebDriver protocol;
// Safari uses the system `safaridriver` (macOS). A missing browser or driver is a failure.
import { execFileSync } from 'node:child_process';

const browsers = process.argv.slice(2);
if (browsers.length === 0) {
  console.error('usage: node scripts/wasm-browsers.mjs <firefox|chrome|edge|safari>...');
  process.exit(2);
}

function which(tool) {
  try {
    return execFileSync(process.platform === 'win32' ? 'where' : 'which', [tool], { encoding: 'utf8' }).split(/\r?\n/)[0];
  } catch {
    return null;
  }
}

function flags(browser) {
  if (browser === 'firefox' || browser === 'chrome' || browser === 'safari') return [`--${browser}`];
  if (browser === 'edge') {
    const driver = which('msedgedriver');
    if (!driver) throw new Error('msedgedriver is not on PATH');
    return ['--chrome', '--chromedriver', driver];
  }
  throw new Error(`unknown browser: ${browser}`);
}

for (const browser of browsers) {
  try {
    execFileSync('wasm-pack', ['test', '--headless', ...flags(browser)], {
      cwd: 'adapters/wasm',
      // Without this the tests run in Node.js, which is covered separately by `wasm-pack test --node`.
      env: { ...process.env, WASM_BINDGEN_USE_BROWSER: '1' },
      stdio: 'inherit',
    });
  } catch (error) {
    console.error(`FAIL: the WASM binding tests did not pass in ${browser}: ${error.message}`);
    process.exit(1);
  }
  console.log(`PASS: WASM binding tests in headless ${browser}`);
}
