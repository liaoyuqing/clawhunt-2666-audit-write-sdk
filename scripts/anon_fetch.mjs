// Anonymous clean fetch: rebuild the repository from the public API alone,
// with no credentials and no git transport, then the work dir is the checkout.
import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';

const OWNER = 'liaoyuqing';
const REPO = 'clawhunt-2666-audit-write-sdk';
const OUT = 'E:/AI接单/Clawhunt-4/delivery/work/2666/clean';

async function anon(path) {
  const res = await fetch('https://api.github.com' + path, {
    headers: { 'User-Agent': 'anon-clean-clone', Accept: 'application/vnd.github+json' },
  });
  const text = await res.text();
  if (!res.ok) throw new Error(path + ' -> ' + res.status + ' ' + text.slice(0, 200));
  return JSON.parse(text);
}

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });

const tree = await anon('/repos/' + OWNER + '/' + REPO + '/git/trees/main?recursive=1');
const blobs = tree.tree.filter((item) => item.type === 'blob');
let written = 0;
for (const item of blobs) {
  const blob = await anon('/repos/' + OWNER + '/' + REPO + '/git/blobs/' + item.sha);
  const target = join(OUT, item.path);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, Buffer.from(blob.content, 'base64'));
  written += 1;
}
console.log(JSON.stringify({ files: written, treeSha: tree.sha, truncated: tree.truncated }, null, 2));
