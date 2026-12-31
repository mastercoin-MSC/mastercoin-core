#!/usr/bin/env node
/**
 * Build-time generator for the "Everyone who has contributed" section of
 * web/mastercoin-org/public/contributors.html.
 *
 * Zero dependencies. Reads git history at build time so the deployed page is
 * completely static and makes zero network requests on load.
 *
 * Usage:
 *   node web/mastercoin-org/scripts/generate-contributors.mjs          # update contributors.html
 *   node web/mastercoin-org/scripts/generate-contributors.mjs --check  # verify contributors.html is up to date
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const TARGET_HTML = path.resolve(__dirname, "..", "public", "contributors.html");

const BEGIN_MARKER = "<!-- BEGIN:GENERATED-CONTRIBUTORS -->";
const END_MARKER = "<!-- END:GENERATED-CONTRIBUTORS -->";

// First Mastercoin v2-era commit landed on 2026-10-31.
const V2_START_DATE = "2026-10-31";
const OMNI_END_DATE = "2026-10-30";

// Automated agent / bot identities excluded from the human contributor list.
const BOT_EMAIL_PATTERNS = [
  /@vo-enterprises\.(?:local|invalid|com)$/i,
  /^cursoragent@cursor\.com$/i,
  /^noreply@github\.com$/i,
  /^mastercoin-bot@users\.noreply\.github\.com$/i,
  /^antonyvo@mail\.grokbot\.com$/i,
  /^muse@anthropic\.com$/i,
  /^muse@antonyvo\.com$/i,
  /^muse@mastercoin\.org$/i,
];

const BOT_NAME_PATTERNS = [
  /^muse\b/i,
  /^ocv muse bot$/i,
  /^cursor agent$/i,
  /^antigravity$/i,
  /^mastercoin bot\b/i,
  /^mastercoin outreach\b/i,
  /^software engineer$/i,
  /^drahtbot$/i,
];

// Canonical identity mapping verified against git history and GitHub commits API.
// Keyed by lowercased email.
const KNOWN_BY_EMAIL = {
  // Omni-era contributors (src/omnicore, src/mastercore*, Omni tests/docs)
  "dexx@bitwatch.co": { name: "dexX7", github: "dexX7" },
  "dexx7@users.noreply.github.com": { name: "dexX7", github: "dexX7" },
  "ugithub@bitwatch.co": { name: "dexX7", github: "dexX7" },
  "zathrasc@gmail.com": { name: "zathras-crypto", github: "zathras-crypto" },
  "zathras-crypto@users.noreply.github.com": { name: "zathras-crypto", github: "zathras-crypto" },
  "bushsolo@gmail.com": { name: "Peter Bushnell (Bushstar)", github: "Bushstar" },
  "bvbfan@abv.bg": { name: "Anthony Fieroni", github: "bvbfan" },
  "sean@msgilligan.com": { name: "Sean Gilligan (msgilligan)", github: "msgilligan" },
  "firstrow@gmail.com": { name: "Andrew", github: "firstrow" },
  "34783741+fengprofile@users.noreply.github.com": { name: "fengprofile", github: "fengprofile" },
  "jakub.bilan@morefromit.com": { name: "Jakub Bilan", github: "jbmfit" },
  "biohfj@gmail.com": { name: "Jon Huang", github: "HuangFJ" },
  "gul@gul.kiev.ua": { name: "Pavel Gulchuk", github: "pgul" },
  "strannix.vagabondan@gmail.com": { name: "Vagabondan", github: "vagabondan" },

  // Mastercoin v2-era contributors
  "5393347+voantony@users.noreply.github.com": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "luckyducky8676@gmail.com": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "antonyvo@mastercoin.org": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "antonyvo@antonys-macbook-pro.local": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "voantony@gmail.com": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "voantony@users.noreply.github.com": { name: "Antony Vo", github: "voantony", role: "maintainer" },
  "266307405+hypothesis-next@users.noreply.github.com": { name: "hypothesis-next", github: "hypothesis-next" },
  "bernardojohnston@proton.me": { name: "Bernardo Johnston", github: "profbernardoj" },
  "kragent66@gmail.com": { name: "kragent66-glitch", github: "kragent66-glitch" },
};

function runGit(args) {
  return execFileSync("git", args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

function isBot(name, email) {
  if (BOT_NAME_PATTERNS.some((re) => re.test(name))) return true;
  if (BOT_EMAIL_PATTERNS.some((re) => re.test(email))) return true;
  return false;
}

function extractNoreplyGithub(email) {
  const m = email.match(/^(?:\d+\+)?([A-Za-z0-9-]+)@users\.noreply\.github\.com$/i);
  return m ? m[1] : null;
}

function collectAuthors(gitArgs) {
  const raw = runGit(gitArgs);
  const byKey = new Map();

  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [rawName = "", rawEmail = ""] = line.split("\t");
    const name = rawName.trim();
    const email = rawEmail.trim().toLowerCase();
    if (!name && !email) continue;
    if (isBot(name, email)) continue;

    const known = KNOWN_BY_EMAIL[email];
    const github = known?.github ?? extractNoreplyGithub(email);
    const displayName = known?.name ?? name;
    const role = known?.role ?? null;
    const dedupeKey = (github || displayName).toLowerCase();

    if (!byKey.has(dedupeKey)) {
      byKey.set(dedupeKey, { name: displayName, github, role });
    }
  }

  return Array.from(byKey.values()).sort((a, b) =>
    a.name.localeCompare(b.name, "en", { sensitivity: "base" })
  );
}

function escapeHtml(str) {
  return str
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderList(entries) {
  return entries
    .map((entry) => {
      const label = entry.role
        ? `${escapeHtml(entry.name)} <span class="contrib-role">(${escapeHtml(entry.role)})</span>`
        : escapeHtml(entry.name);
      if (entry.github) {
        const url = `https://github.com/${encodeURIComponent(entry.github)}`;
        return `    <li><a href="${url}">${label}</a></li>`;
      }
      return `    <li>${label}</li>`;
    })
    .join("\n");
}

function buildBlock() {
  const omniEra = collectAuthors([
    "log",
    "--full-history",
    `--until=${OMNI_END_DATE}`,
    "--format=%aN\t%aE",
    "--",
    "src/omnicore",
    "src/mastercore*",
    "doc/release-notes-omnicore*",
    "test/functional/omni*",
  ]);

  const v2Era = collectAuthors([
    "log",
    `--since=${V2_START_DATE}`,
    "--format=%aN\t%aE",
  ]);

  return [
    BEGIN_MARKER,
    `  <div class="contrib-era">`,
    `   <h3>Mastercoin v2</h3>`,
    `   <ul class="contrib-plain-list">`,
    renderList(v2Era),
    `   </ul>`,
    `  </div>`,
    `  <div class="contrib-era">`,
    `   <h3>Omni Layer / Omni Core era</h3>`,
    `   <ul class="contrib-plain-list">`,
    renderList(omniEra),
    `   </ul>`,
    `  </div>`,
    END_MARKER,
  ].join("\n");
}

function main() {
  const checkOnly = process.argv.includes("--check");
  if (!fs.existsSync(TARGET_HTML)) {
    console.error(`Missing target HTML: ${TARGET_HTML}`);
    process.exit(1);
  }

  const current = fs.readFileSync(TARGET_HTML, "utf8");
  const startIdx = current.indexOf(BEGIN_MARKER);
  const endIdx = current.indexOf(END_MARKER);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    // The published honor page is hand-curated. Do not require or rewrite a generated block.
    if (checkOnly) {
      console.log("contributors.html is hand-curated; generator check skipped.");
      return;
    }
    console.error("contributors.html is hand-curated and has no generated block; refusing to rewrite it.");
    process.exit(1);
  }

  const generated = buildBlock();
  const updated =
    current.slice(0, startIdx) +
    generated +
    current.slice(endIdx + END_MARKER.length);

  if (checkOnly) {
    if (updated !== current) {
      console.error(
        "contributors.html is out of date. Run: node web/mastercoin-org/scripts/generate-contributors.mjs"
      );
      process.exit(1);
    }
    console.log("contributors.html is up to date.");
    return;
  }

  fs.writeFileSync(TARGET_HTML, updated, "utf8");
  console.log(`Updated ${path.relative(REPO_ROOT, TARGET_HTML)}`);
}

main();
