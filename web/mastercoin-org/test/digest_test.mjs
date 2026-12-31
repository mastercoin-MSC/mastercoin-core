import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildFeed, readIssues } from "../scripts/generate-digest-feed.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const read = (name) => fs.readFileSync(path.join(PUBLIC_DIR, name), "utf8");
const escape = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;");

const issues = readIssues();
const feed = read("digest/feed.xml");
const index = read("digest/index.html");
const home = read("index.html");

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mastercoin-digest-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, "scripts"));
  fs.mkdirSync(path.join(dir, "public"));
  fs.copyFileSync(path.join(SITE_DIR, "scripts", "generate-digest-feed.mjs"),
    path.join(dir, "scripts", "generate-digest-feed.mjs"));
  fs.cpSync(path.join(PUBLIC_DIR, "digest"), path.join(dir, "public", "digest"), { recursive: true });
  const feedFile = path.join(dir, "public", "digest", "feed.xml");
  const run = (...args) => spawnSync(process.execPath,
    [path.join(dir, "scripts", "generate-digest-feed.mjs"), ...args],
    { cwd: os.tmpdir(), encoding: "utf8" });
  return { dir, feedFile, run };
}

test("Issue 001 has its headline, dated byline and digest sections", () => {
  const issue = issues.find((entry) => entry.number === 1);
  assert.ok(issue);
  assert.equal(issue.file, "001-entering-2027.html");
  const html = read("digest/" + issue.file);
  assert.equal((html.match(/<h1>/g) || []).length, 1);
  assert.ok(html.includes("<h1>" + escape(issue.title) + "</h1>"));
  assert.match(html, /<p class="digest-byline">Issue 001 · <time datetime="[^"]+">[^<]+<\/time><\/p>/);
  for (const id of ["landed", "verified", "in-flight", "contributors", "next"]) {
    assert.ok(html.includes('<section id="' + id + '"'), "missing section " + id);
  }
  assert.match(html, /not live on mainnet/);
});

test("digest index lists every issue newest first with headline, date and summary", () => {
  const items = [...index.matchAll(/<ol class="digest-issues">([\s\S]*?)<\/ol>/g)];
  assert.equal(items.length, 1);
  const entries = [...items[0][1].matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => m[1]);
  assert.equal(entries.length, issues.length);
  issues.forEach((issue, i) => {
    assert.ok(entries[i].includes('href="/digest/' + issue.file + '">' + escape(issue.title) + "</a>"));
    assert.ok(entries[i].includes('datetime="' + issue.date + '"'));
    assert.ok(entries[i].includes("<p>" + issue.summary.replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;").replaceAll(">", "&gt;") + "</p>"));
  });
});

test("homepage carries one line linking to the latest digest issue", () => {
  const latest = issues[0];
  const links = [...home.matchAll(/<a\b[^>]*href="\/?digest\/[^"]*"[^>]*>([\s\S]*?)<\/a>/g)];
  assert.equal(links.length, 1);
  assert.ok(links[0][0].includes('href="/digest/' + latest.file + '"'));
  assert.equal(links[0][1], "Latest progress report: Issue " +
    String(latest.number).padStart(3, "0") + " — " + escape(latest.title));
  assert.equal((home.match(/Latest progress report:/g) || []).length, 1);
});

test("Atom feed matches the issue pages", () => {
  assert.equal(feed, buildFeed(issues));
  assert.match(feed, /^<\?xml version="1\.0" encoding="utf-8"\?>\n<feed xmlns="http:\/\/www\.w3\.org\/2005\/Atom"/);
  assert.ok(feed.includes('<link rel="self" type="application/atom+xml" href="https://mastercoin.org/digest/feed.xml"/>'));
  const entries = [...feed.matchAll(/<entry>([\s\S]*?)<\/entry>/g)].map((m) => m[1]);
  assert.equal(entries.length, issues.length);
  issues.forEach((issue, i) => {
    assert.ok(entries[i].includes("<id>https://mastercoin.org/digest/" + issue.file + "</id>"));
    assert.ok(entries[i].includes("<updated>" + issue.date + "</updated>"));
  });
});

test("--check detects missing, stale and invalid feeds without writing", (t) => {
  const f = fixture(t);
  const original = fs.readFileSync(f.feedFile, "utf8");
  assert.equal(f.run("--check").status, 0);
  assert.equal(fs.readFileSync(f.feedFile, "utf8"), original);

  fs.writeFileSync(f.feedFile, "stale");
  assert.equal(f.run("--check").status, 1);
  assert.equal(fs.readFileSync(f.feedFile, "utf8"), "stale");

  assert.equal(f.run().status, 0);
  assert.equal(fs.readFileSync(f.feedFile, "utf8"), original);

  fs.unlinkSync(f.feedFile);
  assert.equal(f.run("--check").status, 1);
  assert.equal(fs.existsSync(f.feedFile), false);
  assert.equal(f.run("--unknown").status, 1);
});

test("new issues are ordered newest first and XML characters are escaped", (t) => {
  const f = fixture(t);
  const digest = path.join(f.dir, "public", "digest");
  const source = fs.readFileSync(path.join(digest, "001-entering-2027.html"), "utf8");
  const next = source
    .replace(/<h1>[\s\S]*?<\/h1>/, "<h1>Second &amp; later &lt;issue&gt;</h1>")
    .replace("Issue 001", "Issue 002")
    .replace(/datetime="[^"]+"/, 'datetime="2027-02-01T00:00:00-05:00"');
  const nextFile = path.join(digest, "002-second-issue.html");
  fs.writeFileSync(nextFile, next);
  assert.equal(f.run("--check").status, 1);
  assert.equal(f.run().status, 0);
  const generated = fs.readFileSync(f.feedFile, "utf8");
  assert.ok(generated.indexOf("002-second-issue.html") < generated.indexOf("001-entering-2027.html"));
  assert.ok(generated.includes("Second &amp; later &lt;issue&gt;"));
  assert.ok(generated.includes("<updated>2027-02-01T00:00:00-05:00</updated>"));

  fs.writeFileSync(nextFile, next.replace("2027-02-01T00:00:00-05:00", "not-a-date"));
  assert.equal(f.run().status, 1);
  assert.equal(fs.readFileSync(f.feedFile, "utf8"), generated);
});

test("digest pages use strict CSP, external assets and automatic dark mode", () => {
  for (const name of ["digest/index.html", ...issues.map((issue) => "digest/" + issue.file)]) {
    const html = read(name);
    const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
    assert.ok(csp, name + ": missing CSP");
    const rules = csp[1].split(";").map((rule) => rule.trim());
    assert.ok(rules.includes("style-src 'self'"), name);
    assert.ok(rules.includes("script-src 'self'"), name);
    assert.doesNotMatch(csp[1], /unsafe-inline|unsafe-eval/);
    assert.doesNotMatch(html, /<style\b|\sstyle\s*=|\son[a-z]+\s*=/i, name);
    for (const script of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      assert.match(script[1], /^\s+src="\/[^"]+"\s*$/, name);
      assert.equal(script[2].trim(), "", name);
    }
    assert.ok(html.includes('<link rel="stylesheet" href="/contributors.css">'), name);
    assert.ok(html.includes('<link rel="stylesheet" href="/digest/digest.css">'), name);
  }
  const css = read("contributors.css");
  assert.match(css, /@media \(prefers-color-scheme: dark\)/);
  assert.match(css, /:root\[data-theme="dark"\]/);
  for (const name of ["contributors.css", "digest/digest.css"]) {
    assert.doesNotMatch(read(name), /@import\b|url\(\s*['"]?https?:/i, name);
  }
});

test("digest pages have working local links and fragments", () => {
  for (const name of ["digest/index.html", ...issues.map((issue) => "digest/" + issue.file)]) {
    const html = read(name);
    for (const [, href] of html.matchAll(/<(?:a|link|script|img)\b[^>]*?\s(?:href|src)="([^"]+)"/gi)) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
      const [target, fragment] = href.split("#");
      const clean = target.split("?")[0];
      let file = clean
        ? (clean.startsWith("/") ? path.join(PUBLIC_DIR, clean) : path.resolve(PUBLIC_DIR, path.dirname(name), clean))
        : path.join(PUBLIC_DIR, name);
      if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
      assert.ok(fs.existsSync(file), name + ": missing " + href);
      if (fragment && file.endsWith(".html")) {
        assert.ok(fs.readFileSync(file, "utf8").includes('id="' + fragment + '"'), name + ": missing fragment " + href);
      }
    }
  }
});
