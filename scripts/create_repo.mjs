import { execFileSync } from "node:child_process";

/** GitHub token from wincred; kept in memory only, never written to disk. */
function readCredential() {
  const out = execFileSync("git", ["credential", "fill"], {
    input: "protocol=https\nhost=github.com\n\n",
    encoding: "utf8",
  });
  const user = /username=(\S+)/.exec(out)?.[1];
  const token = /password=(\S+)/.exec(out)?.[1];
  if (!user || !token) throw new Error("credential fill returned nothing");
  return { user, token };
}

async function api(token, method, path, body) {
  const res = await fetch("https://api.github.com" + path, {
    method,
    headers: {
      Authorization: "Bearer " + token,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "clawhunt-2666-delivery",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = { raw: text }; }
  return { status: res.status, json };
}

const { user, token } = readCredential();
const REPO = "clawhunt-2666-audit-write-sdk";
const DESCRIPTION =
  "Audit write SDK: request context, salted IP digest, whitelist summaries, transactional outbox (Python 3.11 / FastAPI / SQLAlchemy 2 / PostgreSQL 16)";

let res = await api(token, "GET", "/repos/" + user + "/" + REPO);
if (res.status === 404) {
  res = await api(token, "POST", "/user/repos", {
    name: REPO,
    private: false,
    description: DESCRIPTION,
    has_issues: false,
    has_wiki: false,
    auto_init: false,
  });
}
console.log(JSON.stringify({
  owner: user,
  createStatus: res.status,
  full_name: res.json?.full_name,
  private: res.json?.private,
  default_branch: res.json?.default_branch,
  html_url: res.json?.html_url,
  message: res.json?.message,
}, null, 2));
