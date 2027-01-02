// Refuse to deploy over hand edits in mastercoin-MSC/mastercoin-org.
//
// Usage: node check-deploy-drift.mjs <deployment-repo-dir> [baseline-sha]
// The baseline defaults to the approved mastercoin-org commit below and
// can be overridden (reviewed core PR, or tests) via the second argument
// or the MASTERCOIN_ORG_BASELINE environment variable.
//
// Every commit after the baseline must be a deploy made by this workflow:
// author and committer are github-actions[bot], and the message carries
// both the Mastercoin-Org-Deploy trailer and a full Source-Commit trailer.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const APPROVED_BASELINE = "367202074c60931fc6f2b65151006cdc831cf102";
export const BOT_NAME = "github-actions[bot]";
export const BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com";
export const DEPLOY_TRAILER = "Mastercoin-Org-Deploy: 1";

function git(repo, args) {
  return execFileSync("git", ["-C", repo, ...args], { encoding: "utf8" }).trim();
}

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

export function checkDeployDrift(repo, baseline) {
  let head;
  try {
    head = git(repo, ["rev-parse", "--verify", "HEAD"]);
    git(repo, ["cat-file", "-e", `${baseline}^{commit}`]);
  } catch {
    fail(
      `approved baseline ${baseline} is not present in ${repo}. ` +
        "Refusing to deploy; a maintainer must update the baseline through a reviewed mastercoin-core pull request.",
    );
  }
  let isAncestor = true;
  try {
    git(repo, ["merge-base", "--is-ancestor", baseline, "HEAD"]);
  } catch {
    isAncestor = false;
  }
  if (!isAncestor) {
    fail(
      `approved baseline ${baseline} is not an ancestor of mastercoin-org HEAD ${head}. ` +
        "Refusing to deploy; a maintainer must update the baseline through a reviewed mastercoin-core pull request.",
    );
  }

  const commits = git(repo, ["rev-list", "--reverse", `${baseline}..HEAD`])
    .split("\n")
    .filter(Boolean);
  const offenders = [];
  for (const sha of commits) {
    const [authorName, authorEmail, committerName, committerEmail] = git(repo, [
      "log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce", sha,
    ]).split("\0");
    const message = git(repo, ["log", "-1", "--format=%B", sha]);
    const lines = message.split("\n");
    const isWorkflowCommit =
      authorName === BOT_NAME &&
      authorEmail === BOT_EMAIL &&
      committerName === BOT_NAME &&
      committerEmail === BOT_EMAIL &&
      lines.includes(DEPLOY_TRAILER) &&
      lines.some((line) => /^Source-Commit: [0-9a-f]{40}$/.test(line));
    if (!isWorkflowCommit) offenders.push(sha);
  }

  if (offenders.length > 0) {
    console.error(
      "error: mastercoin-org main has commits not produced by the deploy workflow:\n" +
        offenders.map((sha) => `  ${sha}`).join("\n") +
        "\nPort those edits into mastercoin-MSC/mastercoin-core (web/mastercoin-org) " +
        "through a pull request, then have a maintainer update the approved baseline " +
        "in web/mastercoin-org/scripts/check-deploy-drift.mjs through a reviewed core pull request. " +
        "Refusing to overwrite them.",
    );
    process.exit(1);
  }
  console.log(
    `mastercoin-org drift check passed: ${commits.length} post-baseline commit(s), all from the deploy workflow.`,
  );
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const repo = process.argv[2];
  if (!repo) {
    console.error("usage: node check-deploy-drift.mjs <deployment-repo-dir> [baseline-sha]");
    process.exit(2);
  }
  const baseline = process.argv[3] || process.env.MASTERCOIN_ORG_BASELINE || APPROVED_BASELINE;
  checkDeployDrift(repo, baseline);
}
