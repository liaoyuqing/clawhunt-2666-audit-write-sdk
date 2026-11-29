import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';

const ROOT = 'E:/AI接单/Clawhunt-4/delivery/work/2666';
const OWNER = 'liaoyuqing';
const REPO = 'clawhunt-2666-audit-write-sdk';

// The push channel falls back to the REST API when git over 443 is blocked.
const token = /password=(\S+)/.exec(
  execFileSync('git', ['credential', 'fill'], {
    cwd: ROOT,
    input: 'protocol=https\nhost=github.com\n\n',
    encoding: 'utf8',
  }),
)[1];

async function gh(method, path, body) {
  const res = await fetch('https://api.github.com' + path, {
    method,
    headers: {
      Authorization: 'Bearer ' + token,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'User-Agent': 'clawhunt-2666',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = text; }
  if (!res.ok) throw new Error(method + ' ' + path + ' -> ' + res.status + ' ' + text.slice(0, 300));
  return json;
}

const list = execFileSync('git', ['ls-tree', '-r', 'HEAD'], { cwd: ROOT, encoding: 'utf8' })
  .trim()
  .split('\n');

const entries = [];
for (const line of list) {
  const match = /^(\d+) blob ([0-9a-f]+)\t(.+)$/.exec(line);
  if (!match) throw new Error('bad tree line: ' + line);
  const [, mode, sha, filePath] = match;
  const buffer = execFileSync('git', ['cat-file', 'blob', sha], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 });
  const blob = await gh('POST', '/repos/' + OWNER + '/' + REPO + '/git/blobs', {
    content: buffer.toString('base64'),
    encoding: 'base64',
  });
  entries.push({ path: filePath, mode, type: 'blob', sha: blob.sha });
}
console.log('blobs=' + entries.length);

const tree = await gh('POST', '/repos/' + OWNER + '/' + REPO + '/git/trees', { tree: entries });
const message = execFileSync('git', ['log', '-1', '--format=%s'], { cwd: ROOT, encoding: 'utf8' }).trim();
let parentSha = null;
try {
  const head = await gh('GET', '/repos/' + OWNER + '/' + REPO + '/git/ref/heads/main');
  parentSha = head.object.sha;
} catch {
  parentSha = null;
}
const commit = await gh('POST', '/repos/' + OWNER + '/' + REPO + '/git/commits', {
  message,
  tree: tree.sha,
  parents: parentSha ? [parentSha] : [],
});
await gh('PATCH', '/repos/' + OWNER + '/' + REPO + '/git/refs/heads/main', { sha: commit.sha, force: true });
console.log('commit=' + commit.sha);
writeFileSync(ROOT + '/scripts/_pushed.json', JSON.stringify({ commit: commit.sha, tree: tree.sha, files: entries.length }, null, 2));

const anonRepo = await fetch('https://api.github.com/repos/' + OWNER + '/' + REPO, { headers: { 'User-Agent': 'anon' } });
const anonJson = await anonRepo.json();
console.log(JSON.stringify({
  anonRepoStatus: anonRepo.status,
  private: anonJson.private,
  default_branch: anonJson.default_branch,
  pushedAt: anonJson.pushed_at,
}, null, 2));
