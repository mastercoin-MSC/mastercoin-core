import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildFeed, readIssues } from "../scripts/generate-updates-feed.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const read = (name) => fs.readFileSync(path.join(PUBLIC_DIR, name), "utf8");
const escape = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;");

const issues = readIssues();
const feed = read("updates/feed.xml");
const index = read("updates/index.html");
const home = read("index.html");

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mastercoin-updates-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, "scripts"));
  fs.mkdirSync(path.join(dir, "public"));
  fs.copyFileSync(path.join(SITE_DIR, "scripts", "generate-updates-feed.mjs"),
    path.join(dir, "scripts", "generate-updates-feed.mjs"));
  fs.cpSync(path.join(PUBLIC_DIR, "updates"), path.join(dir, "public", "updates"), { recursive: true });
  const feedFile = path.join(dir, "public", "updates", "feed.xml");
  fs.cpSync(path.join(PUBLIC_DIR, "digest"), path.join(dir, "public", "digest"), { recursive: true });
  const run = (...args) => spawnSync(process.execPath,
    [path.join(dir, "scripts", "generate-updates-feed.mjs"), ...args],
    { cwd: os.tmpdir(), encoding: "utf8" });
  return { dir, feedFile, run };
}

test("Issue 001 has its headline, dated byline and updates sections", () => {
  const issue = issues.find((entry) => entry.number === 1);
  assert.ok(issue);
  assert.equal(issue.file, "001-entering-2027.html");
  const html = read("updates/" + issue.file);
  assert.equal((html.match(/<h1>/g) || []).length, 1);
  assert.ok(html.includes("<h1>" + escape(issue.title) + "</h1>"));
  assert.match(html, /<p class="updates-byline">Post · Antony Vo · <time datetime="[^"]+">[^<]+<\/time><\/p>/);
  for (const id of ["revival", "done", "people", "now", "next"]) {
    assert.ok(html.includes('<section id="' + id + '"'), "missing section " + id);
  }
  assert.match(html, /not live on mainnet/);
});

test("Issue 002 has its headline, PR-linked dated byline and updates sections", () => {
  const issue = issues.find((entry) => entry.number === 2);
  assert.ok(issue);
  assert.equal(issue.file, "002-phases-0-2-complete.html");
  const html = read("updates/" + issue.file);
  assert.equal((html.match(/<h1>/g) || []).length, 1);
  assert.ok(html.includes("<h1>" + escape(issue.title) + "</h1>"));
  assert.match(html, /<p class="updates-byline">Post · Antony Vo · <a href="https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core\/pull\/\d+"><time datetime="[^"]+">[^<]+<\/time><\/a><\/p>/);
  for (const id of ["contents", "roadmap", "why", "previously", "now", "next"]) {
    assert.ok(html.includes('id="' + id + '"'), "missing section " + id);
  }
  assert.match(html, /not live on mainnet/);
  assert.ok(html.includes('href="/updates/002-phases-0-2-complete.asc"'), "signature link");
  assert.ok(fs.existsSync(path.join(PUBLIC_DIR, "updates", "002-phases-0-2-complete.asc")), "signature file");
  assert.ok(fs.existsSync(path.join(PUBLIC_DIR, "updates", "002-phases-0-2-complete.md")), "signed source");
});

test("updates index lists every issue newest first with headline, date and summary", () => {
  const items = [...index.matchAll(/<ol class="updates-list">([\s\S]*?)<\/ol>/g)];
  assert.equal(items.length, 1);
  const entries = [...items[0][1].matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => m[1]);
  assert.equal(entries.length, issues.length);
  issues.forEach((issue, i) => {
    assert.ok(entries[i].includes('href="/updates/' + issue.file + '">' + escape(issue.title) + "</a>"));
    assert.ok(entries[i].includes('datetime="' + issue.date + '"'));
    assert.ok(entries[i].includes('<p class="updates-summary">' + issue.summary.replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;").replaceAll(">", "&gt;") + "</p>"));
  });
});

test("homepage features the latest update near the top", () => {
  const latest = issues.reduce((a, b) => (b.number > a.number ? b : a));
  const blockStart = home.indexOf('id="latest"');
  assert.ok(blockStart > -1, "homepage has a latest-updates block");
  assert.ok(blockStart < home.indexOf('id="pillars"'), "latest block sits near the top");
  const block = home.slice(blockStart, home.indexOf("</section>", blockStart));
  assert.ok(block.includes('href="/updates/' + latest.file + '"'), "features the latest issue");
  assert.ok(block.includes(latest.title), "shows its title");
  assert.ok(block.includes('href="/updates/"'), "links to all updates");
  assert.doesNotMatch(home, /href="\/?digest\//);
  assert.ok(index.includes('href="/contributors.html"'));
  assert.ok(read("updates/001-entering-2027.html").includes('href="/contributors.html"'));
});

test("homepage whitepaper and Exodus links point at the audit, the v2 spec and the archived sources", () => {
  assert.ok(home.includes('href="https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/WHITEPAPER-AUDIT.md"'), "stat links the whitepaper audit");
  assert.ok(home.includes('href="https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/MASTERCOIN-SPEC.md"'), "stat links the v2 spec");
  assert.ok(home.includes('href="/archive/second-bitcoin-whitepaper-v0.5-2012-01-06.pdf"'), "heritage links the whitepaper itself");
  assert.ok(home.includes('href="/archive/bitcointalk-265488-mastercoin-exodus-thread.html"'), "heritage links the Exodus announcement archive");
  for (const href of [
    "https://www.onchainatlas.org/mastercoin-omni-layer/history/",
    "https://wallet.mastercoin.org",
    "https://signet.mastercoin.org",
    'doc/mastercoin/UNIFIED-MSC1-ADDRESS-SPEC.md"',
    'doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md"',
    'doc/mastercoin/VERIFY-MILESTONES.md"',
    '/pull/1061"', '/pull/1062"', '/issues/448"',
    '/tree/port/core-v32.1"',
    'doc/mastercoin/PEG-DESIGN.md"',
    'doc/mastercoin/design/REVERSIBLE-SENDS.md"',
    'doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md"',
  ]) {
    assert.ok(home.includes(href), "timeline links " + href);
  }
});

test("old digest addresses redirect to Updates and the old feed remains an alias", () => {
  for (const [oldName, target] of [
    ["index.html", "/updates/"],
    ["001-entering-2027.html", "/updates/001-entering-2027.html"],
  ]) {
    const html = read("digest/" + oldName);
    assert.ok(html.includes('<meta http-equiv="refresh" content="0; url=' + target + '">'));
    assert.ok(html.includes('<link rel="canonical" href="https://mastercoin.org' + target + '">'));
  }
  assert.equal(read("digest/feed.xml"), feed);
});

test("Atom feed matches the issue pages", () => {
  assert.equal(feed, buildFeed(issues));
  assert.match(feed, /^<\?xml version="1\.0" encoding="utf-8"\?>\n<feed xmlns="http:\/\/www\.w3\.org\/2005\/Atom"/);
  assert.ok(feed.includes('<link rel="self" type="application/atom+xml" href="https://mastercoin.org/updates/feed.xml"/>'));
  const entries = [...feed.matchAll(/<entry>([\s\S]*?)<\/entry>/g)].map((m) => m[1]);
  assert.equal(entries.length, issues.length);
  issues.forEach((issue, i) => {
    assert.ok(entries[i].includes("<id>https://mastercoin.org/updates/" + issue.file + "</id>"));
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
  const updates = path.join(f.dir, "public", "updates");
  const source = fs.readFileSync(path.join(updates, "001-entering-2027.html"), "utf8");
  const next = source
    .replace(/<h1>[\s\S]*?<\/h1>/, "<h1>Second &amp; later &lt;issue&gt;</h1>")
    .replace("Post · Antony Vo","Release notes · Antony Vo")
    .replace(/datetime="[^"]+"/, 'datetime="2027-02-01T00:00:00-05:00"');
  const nextFile = path.join(updates, "003-third-issue.html");
  fs.writeFileSync(nextFile, next);
  assert.equal(f.run("--check").status, 1);
  assert.equal(f.run().status, 0);
  const generated = fs.readFileSync(f.feedFile, "utf8");
  assert.ok(generated.indexOf("003-third-issue.html") < generated.indexOf("001-entering-2027.html"));
  assert.ok(generated.includes("Second &amp; later &lt;issue&gt;"));
  assert.ok(generated.includes('<category term="Release notes"/>'));
  assert.ok(generated.includes("<updated>2027-02-01T00:00:00-05:00</updated>"));

  fs.writeFileSync(nextFile, next.replace("2027-02-01T00:00:00-05:00", "not-a-date"));
  assert.equal(f.run().status, 1);
  assert.equal(fs.readFileSync(f.feedFile, "utf8"), generated);
});

test("updates pages use strict CSP and the current site theme", () => {
  for (const name of ["updates/index.html", ...issues.map((issue) => "updates/" + issue.file)]) {
    const html = read(name);
    const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
    assert.ok(csp, name + ": missing CSP");
    const rules = csp[1].split(";").map((rule) => rule.trim());
    const isPost = name !== "updates/index.html";
    if (isPost) {
      assert.ok(rules.includes("style-src 'self' https://giscus.app"), name + ": post pages may load the giscus stylesheet");
      assert.ok(rules.includes("script-src 'self' https://giscus.app"), name + ": post pages may load the giscus comment script");
    } else {
      assert.ok(rules.includes("style-src 'self'"), name);
      assert.ok(rules.includes("script-src 'self'"), name);
    }
    assert.doesNotMatch(csp[1], /unsafe-inline|unsafe-eval/);
    const frameRules = rules.filter((rule) => rule.startsWith("frame-src"));
    if (name === "updates/001-entering-2027.html") {
      assert.deepEqual(frameRules, ["frame-src https://www.youtube-nocookie.com https://giscus.app"], name);
    } else if (isPost) {
      assert.deepEqual(frameRules, ["frame-src https://giscus.app"], name);
    } else {
      assert.deepEqual(frameRules, [], name + ": frame-src exceptions are scoped to post pages");
    }
    assert.doesNotMatch(html, /<style\b|\sstyle\s*=|\son[a-z]+\s*=/i, name);
    for (const script of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      assert.equal(script[2].trim(), "", name);
      if (script[1].includes('src="https://giscus.app/client.js"')) {
        assert.ok(isPost, name + ": the giscus embed belongs on post pages only");
        continue;
      }
      assert.match(script[1], /^\s+src="\/[^"]+"\s*$/, name);
    }
    assert.ok(html.includes('<link rel="stylesheet" href="/styles.css?v=20270102c">'), name);
    assert.ok(html.includes('<link rel="stylesheet" href="/updates/updates.css?v=20270102c">'), name);
    assert.doesNotMatch(html, /<main[\s\S]*\[[^\]\n]+\]\([^)\n]+\)/, name + ": unrendered Markdown link");
    const main = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
    assert.ok(main, name + ": missing main");
    assert.doesNotMatch(main[1], /\*\*/, name + ": unrendered Markdown bold");
  }
  assert.doesNotMatch(read("updates/updates.css"), /@import\b|url\(\s*['"]?https?:/i);
});

test("post pages carry the giscus comments embed, pinned to the Updates comments category", () => {
  for (const issue of issues) {
    const html = read("updates/" + issue.file);
    const embeds = [...html.matchAll(/<script\b[^>]*src="https:\/\/giscus\.app\/client\.js"[^>]*>/gi)];
    assert.equal(embeds.length, 1, issue.file + ": exactly one giscus embed");
    const tag = embeds[0][0];
    for (const attr of [
      'data-repo="mastercoin-MSC/mastercoin-core"',
      'data-repo-id="R_kgDOVd752Q"',
      'data-category="Updates comments"',
      'data-category-id="DIC_kwDOVd752c4DO4Go"',
      'data-mapping="pathname"',
    ]) {
      assert.ok(tag.includes(attr), issue.file + ": " + attr);
    }
  }
  assert.doesNotMatch(read("updates/index.html"), /giscus/, "no embed on the updates index");
  const headers = read("_headers");
  const blocks = headers.split(/\n(?=\/)/);
  for (const block of blocks) {
    if (/^\/updates\/\d{3,}-/.test(block)) {
      assert.ok(block.includes("https://giscus.app"), block);
    } else {
      assert.doesNotMatch(block, /giscus/, block);
    }
  }
});

test("the frame-src exception exists only in the Issue 001 header rule", () => {
  const headers = read("_headers");
  const blocks = headers.split(/\n(?=\/)/);
  for (const block of blocks) {
    if (block.startsWith("/updates/001-entering-2027.html")) {
      assert.ok(block.includes("frame-src https://www.youtube-nocookie.com"), block);
    } else if (/^\/updates\/\d{3,}-/.test(block)) {
      assert.doesNotMatch(block, /youtube-nocookie/, block);
    } else {
      assert.doesNotMatch(block, /frame-src/, block);
    }
  }
  const post = read("updates/001-entering-2027.html");
  const iframes = [...post.matchAll(/<iframe\b[^>]*>/gi)];
  assert.equal(iframes.length, 1);
  assert.ok(iframes[0][0].includes('src="https://www.youtube-nocookie.com/embed/8dbJOFJbYi0"'));
  assert.ok(iframes[0][0].includes('referrerpolicy="strict-origin-when-cross-origin"'), "the embed must override the page's no-referrer policy or YouTube answers Error 153");
});

test("updates pages have working local links and fragments", () => {
  for (const name of ["updates/index.html", ...issues.map((issue) => "updates/" + issue.file)]) {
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

test("custom Giscus Sapphire theme stylesheets exist without external imports or URLs", () => {
  for (const [file, primary] of [
    ["updates/giscus-light.css", "#005b99"],
    ["updates/giscus-dark.css", "#0073be"],
  ]) {
    const css = read(file);
    assert.ok(css.includes(primary), file + ": missing Sapphire primary color " + primary);
    assert.doesNotMatch(css, /@import\b|url\(\s*['"]?https?:/i, file + ": must not reference external imports or URLs");
  }
});

test("Issues 001 and 002 include previous/next issue pager cross-links", () => {
  const issue1 = read("updates/001-entering-2027.html");
  const issue2 = read("updates/002-phases-0-2-complete.html");
  assert.ok(issue1.includes('class="issue-pager"'), "Issue 001 missing .issue-pager");
  assert.ok(issue1.includes('href="/updates/002-phases-0-2-complete.html"'), "Issue 001 pager must link to Issue 002");
  assert.ok(issue2.includes('class="issue-pager"'), "Issue 002 missing .issue-pager");
  assert.ok(issue2.includes('href="/updates/001-entering-2027.html"'), "Issue 002 pager must link to Issue 001");
  assert.ok(issue2.includes('href="https://github.com/OmniLayer/omnicore/issues/1348"'), "Issue 002 must preserve OmniLayer#1348 link");
});
