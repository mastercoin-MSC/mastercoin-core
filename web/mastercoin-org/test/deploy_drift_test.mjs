import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.resolve(__dirname, "..", "scripts", "check-deploy-drift.mjs");
const BOT_NAME = "github-actions[bot]";
const BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com";
const SOURCE_SHA = "0123456789abcdef0123456789abcdef01234567";

function git(repo, args, env = {}) {
  return execFileSync("git", ["-C", repo, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  }).trim();
}

function commit(repo, label, { name = "A Human", email = "human@example.com", message } = {}) {
  fs.writeFileSync(path.join(repo, `${label}.txt`), `${label}\n`);
  git(repo, ["add", `${label}.txt`]);
  const identity = {
    GIT_AUTHOR_NAME: name,
    GIT_AUTHOR_EMAIL: email,
    GIT_COMMITTER_NAME: name,
    GIT_COMMITTER_EMAIL: email,
  };
  git(repo, ["commit", "-m", message ?? `commit ${label}`], identity);
  return git(repo, ["rev-parse", "HEAD"]);
}

function makeRepo(t) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "mastercoin-org-drift-"));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  git(repo, ["init", "-b", "main"]);
  const baseline = commit(repo, "baseline");
  return { repo, baseline };
}

function runCheck(repo, baseline) {
  return spawnSync(process.execPath, [SCRIPT, repo, baseline], { encoding: "utf8" });
}

const botCommit = (repo, label) =>
  commit(repo, label, {
    name: BOT_NAME,
    email: BOT_EMAIL,
    message: `deploy: update mastercoin.org from mastercoin-core\n\nSource-Commit: ${SOURCE_SHA}\nMastercoin-Org-Deploy: 1\n`,
  });

test("drift check accepts the approved baseline itself", (t) => {
  const { repo, baseline } = makeRepo(t);
  const result = runCheck(repo, baseline);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /drift check passed/);
});

test("drift check accepts a previous deploy by this workflow", (t) => {
  const { repo, baseline } = makeRepo(t);
  botCommit(repo, "deploy1");
  const result = runCheck(repo, baseline);
  assert.equal(result.status, 0, result.stderr);
});

test("drift check refuses a foreign commit and names its hash", (t) => {
  const { repo, baseline } = makeRepo(t);
  botCommit(repo, "deploy1");
  const foreign = commit(repo, "handedit");
  const result = runCheck(repo, baseline);
  assert.equal(result.status, 1);
  assert.match(result.stderr, new RegExp(foreign));
  assert.match(result.stderr, /Port those edits into mastercoin-MSC\/mastercoin-core/);
});

test("drift check refuses a bot commit without the deploy trailers", (t) => {
  const { repo, baseline } = makeRepo(t);
  const sha = commit(repo, "forged", {
    name: BOT_NAME,
    email: BOT_EMAIL,
    message: "deploy: lookalike without trailers",
  });
  const result = runCheck(repo, baseline);
  assert.equal(result.status, 1);
  assert.match(result.stderr, new RegExp(sha));
});

test("drift check refuses when the baseline is not an ancestor", (t) => {
  const { repo } = makeRepo(t);
  const result = runCheck(repo, SOURCE_SHA);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /baseline/);
});
