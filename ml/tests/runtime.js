// Locate PHP and a Chrome-family browser on Linux, macOS or Windows, and drive the
// browser over the DevTools pipe. Branded Chrome ignores --load-extension since 137,
// so extensions are loaded with Extensions.loadUnpacked instead.
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '../..');

function runs(command, args) {
  return spawnSync(command, args, { encoding: 'utf8' }).status === 0;
}

/** PHP command as [binary, ...flags]; enables mbstring when php.ini leaves it off (plain Windows zips). */
function phpCommand() {
  const local = path.join(root, 'ml/.runtime/php-8.4.26/sapi/cli/php');
  const binary = [process.env.PHISHING_PHP, fs.existsSync(local) ? local : null, 'php']
    .find(candidate => candidate && runs(candidate, ['-v']));
  if (!binary) throw new Error('PHP not found: install PHP 8.1+, put it on PATH, or set PHISHING_PHP');
  if (runs(binary, ['-r', 'exit(extension_loaded("mbstring") ? 0 : 1);'])) return [binary];
  const dir = spawnSync(binary, ['-r', 'echo dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . "ext";'], { encoding: 'utf8' }).stdout;
  return [binary, '-d', `extension_dir=${dir}`, '-d', 'extension=mbstring'];
}

/** Browser executable: PHISHING_TEST_BROWSER, else Google Chrome, else Chromium. */
function browserPath() {
  if (process.env.PHISHING_TEST_BROWSER) return process.env.PHISHING_TEST_BROWSER;
  const env = process.env;
  const candidates = process.platform === 'win32'
    ? [env.PROGRAMFILES, env['PROGRAMFILES(X86)'], env.LOCALAPPDATA].filter(Boolean).map(base => path.join(base, 'Google/Chrome/Application/chrome.exe'))
    : process.platform === 'darwin'
      ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium']
      : ['/usr/bin/google-chrome-stable', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  const found = candidates.find(candidate => fs.existsSync(candidate));
  if (!found) throw new Error('No Chrome or Chromium found; set PHISHING_TEST_BROWSER to its executable');
  return found;
}

/** Headless browser with a temporary profile, controlled over --remote-debugging-pipe. */
function launchBrowser(profile) {
  const child = spawn(browserPath(), ['--headless=new', '--no-first-run', '--no-default-browser-check',
    '--remote-debugging-pipe', '--enable-unsafe-extension-debugging', `--user-data-dir=${profile}`, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  let log = '', buffer = '', id = 0;
  const waiting = new Map();
  child.stderr.on('data', chunk => { log = (log + chunk).slice(-8000); });
  child.stdio[4].on('data', chunk => {
    buffer += chunk;
    for (let end; (end = buffer.indexOf('\0')) >= 0; buffer = buffer.slice(end + 1)) {
      const message = JSON.parse(buffer.slice(0, end));
      if (!message.id || !waiting.has(message.id)) continue;
      const { resolve, reject } = waiting.get(message.id); waiting.delete(message.id);
      if (message.error) reject(new Error(message.error.message)); else resolve(message.result);
    }
  });
  child.on('exit', () => { for (const { reject } of waiting.values()) reject(new Error(`Browser exited: ${log}`)); waiting.clear(); });
  return {
    child,
    call(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        const next = ++id; waiting.set(next, { resolve, reject });
        child.stdio[3].write(JSON.stringify({ id: next, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
      });
    },
    async loadExtension(directory) {
      return (await this.call('Extensions.loadUnpacked', { path: directory })).id;
    },
    close() { child.stdio[3].end(); },
  };
}

module.exports = { phpCommand, browserPath, launchBrowser };
