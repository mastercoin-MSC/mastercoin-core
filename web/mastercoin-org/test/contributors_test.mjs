import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const CONTRIBUTORS_HTML = path.join(PUBLIC_DIR, "contributors.html");
const CONTRIBUTORS_CSS = path.join(PUBLIC_DIR, "contributors.css");
const CONTRIBUTORS_JS = path.join(PUBLIC_DIR, "contributors.js");
const INDEX_HTML = path.join(PUBLIC_DIR, "index.html");
const GENERATOR = path.join(SITE_DIR, "scripts", "generate-contributors.mjs");
const ARCHIVE_DIR = path.join(PUBLIC_DIR, "archive");

const html = fs.readFileSync(CONTRIBUTORS_HTML, "utf8");
const css = fs.readFileSync(CONTRIBUTORS_CSS, "utf8");
const js = fs.readFileSync(CONTRIBUTORS_JS, "utf8");
const indexHtml = fs.readFileSync(INDEX_HTML, "utf8");

function section(id) {
  const match = html.match(new RegExp('<section id="' + id + '"[\\s\\S]*?</section>'));
  assert.ok(match, "missing #" + id + " section");
  return match[0];
}

test("contributors.html keeps strict CSP with zero inline scripts/styles and zero network requests on load", () => {
  assert.match(html, /http-equiv="Content-Security-Policy"/i);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.doesNotMatch(html, /unsafe-inline/i);
  assert.doesNotMatch(html, /<style\b/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc="\/)[^>]*>/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.match(html, /<link rel="stylesheet" href="\/contributors\.css">/);
  assert.match(html, /<script src="\/theme-init\.js"><\/script>/);
  assert.match(html, /<script src="\/contributors\.js"><\/script>/);
  assert.doesNotMatch(html, /\b(?:src|href)="https?:\/\/[^"]*\.(?:js|css|woff2?|ttf|png|jpg|svg)"/i);
  assert.doesNotMatch(css, /@import\b/i);
  assert.doesNotMatch(css, /url\(\s*['"]?https?:/i);
});

test("theme toggle uses the shared mastercoin-org-theme key", () => {
  const init = fs.readFileSync(path.join(PUBLIC_DIR, "theme-init.js"), "utf8");
  assert.match(init, /mastercoin-org-theme/);
  assert.match(js, /mastercoin-org-theme/);
  for (const choice of ["light", "dark", "auto"]) {
    assert.match(html, new RegExp('data-theme-choice="' + choice + '"'));
  }
});

test("generator --check does not replace the hand-curated contributor list", () => {
  const before = fs.readFileSync(CONTRIBUTORS_HTML, "utf8");
  execFileSync(process.execPath, [GENERATOR, "--check"], { stdio: "pipe" });
  assert.equal(fs.readFileSync(CONTRIBUTORS_HTML, "utf8"), before);
  assert.doesNotMatch(before, /BEGIN:GENERATED-CONTRIBUTORS/);
});

test("no commit counts appear anywhere on contributors.html", () => {
  assert.doesNotMatch(html, /\b\d[\d,]*\s+commits?\b/i);
});

test("museum sections and required honor entries are present, and voantony is not featured", () => {
  const ids = [...html.matchAll(/<section id="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(ids, ["about", "quantum", "revival", "recorded-awards", "community", "omni", "everyone", "archive"]);

  const quantum = section("quantum");
  assert.match(quantum, /<article class="placard feature" id="david-johnston">/);
  assert.match(quantum, /David Johnston/);
  assert.match(quantum, /Bernardo/);
  assert.match(quantum, /981,797/);
  assert.match(quantum, /QSB/);
  assert.match(quantum, /Signet/i);

  const revival = section("revival");
  assert.match(revival, /hypothesis-next/);
  assert.match(revival, /Early contributor to the Mastercoin revival/);
  assert.match(revival, /first revival contributor/);
  assert.match(revival, /Bernardo Johnston/);

  const community = section("community");
  for (const name of [
    "u/Old_Veterinarian6986",
    "u/Ok_Currency7998",
    "u/Odd-Treacle6822",
    "u/keenlyyawningdentist",
  ]) {
    assert.ok(community.includes(name), "expected " + name);
  }

  const omni = section("omni");
  for (const name of [
    "Willett",
    "Marv Schneider",
    "zathras-crypto",
    "dexX7",
    "Bushstar",
    "Sean Gilligan",
    "Germán Ferreyra",
    "Adam Chamely",
    "Craig Sellars",
    "Ron Gross",
    "Antoniy Shumanov",
  ]) {
    assert.ok(omni.includes(name), "expected " + name + " in #omni");
  }

  for (const id of ["quantum", "revival", "community", "omni"]) {
    const text = section(id).replace('<a href="https://github.com/voantony">voantony</a> is the maintainer of Mastercoin Core.', "");
    assert.doesNotMatch(text, /voantony|Antony Vo/i, id + " features voantony");
  }
  assert.doesNotMatch(html, /Loshan|losh11/);
});

test("Everyone who contributed separates the Omni years and the revival, lists voantony as maintainer only, and credits Bitcoin Core", () => {
  const everyone = section("everyone");
  assert.match(everyone, /Mastercoin and Omni years/);
  assert.match(everyone, /Revival \(Mastercoin Core, 2026\)/);
  assert.match(everyone, /<span class="who"><a href="https:\/\/github\.com\/voantony">voantony<\/a><\/span><span class="what">Maintainer<\/span>/);
  assert.match(everyone, /Bitcoin Core authors are not listed/);
  assert.match(everyone, /Neo Carmack/);
  assert.match(everyone, /Ben Fei/);
  assert.match(everyone, /obd/);
});

test("archive local copies are linked with relative paths and exist", () => {
  const archive = section("archive");
  const links = [...archive.matchAll(/href="(archive\/[^"]+)"/g)].map((m) => m[1]);
  assert.ok(links.length >= 9, "expected relative archive links");
  assert.doesNotMatch(archive, /href="\/archive\//);
  for (const link of links) {
    assert.ok(fs.existsSync(path.join(PUBLIC_DIR, link)), "missing " + link);
  }
  assert.ok(fs.readdirSync(ARCHIVE_DIR).length >= 9);
});

test("homepage links to contributors.html from the contributors section and footer", () => {
  const contribute = indexHtml.match(/<section[^>]*id="contribute"[\s\S]*?<\/section>/);
  assert.ok(contribute, "missing #contribute section in index.html");
  assert.match(contribute[0], /href="\/?contributors\.html"/i);

  const footerMatch = indexHtml.match(/<footer[\s\S]*?<\/footer>/);
  assert.ok(footerMatch, "missing <footer> in index.html");
  assert.match(footerMatch[0], /href="\/?contributors\.html"/i);
});

test("contributors logo links home and the footer Back to top link stays on the page", () => {
  const header = html.match(/<header[\s\S]*?<\/header>/);
  const footer = html.match(/<footer[\s\S]*?<\/footer>/);
  assert.ok(header && footer);
  assert.match(header[0], /<a class="site" href="\/" aria-label="Mastercoin home">/);
  assert.match(footer[0], /<a href="#top">Back to top ↑<\/a>/);
});

test("main website pages have existing local links and no inline styles", () => {
  for (const page of ["index.html", "contributors.html", "contribute.html", "integrate.html"]) {
    const content = fs.readFileSync(path.join(PUBLIC_DIR, page), "utf8");
    assert.doesNotMatch(content, /<style\b|\sstyle\s*=/i, page);
    for (const [, href] of content.matchAll(/<(?:a|link|script|img)\b[^>]*?\s(?:href|src)="([^"]+)"/gi)) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
      const [targetAndQuery, fragment] = href.split("#");
      const target = targetAndQuery.split("?")[0];
      const relative = target === "/" ? "index.html" : target.startsWith("/") ? target.slice(1) : (target === "./" ? "index.html" : target);
      const file = relative ? path.join(PUBLIC_DIR, relative) : path.join(PUBLIC_DIR, page);
      assert.ok(fs.existsSync(file), page + ": missing local target " + href);
      if (fragment && file.endsWith(".html")) {
        const linked = fs.readFileSync(file, "utf8");
        assert.ok(linked.includes('id="' + fragment + '"'), page + ": missing fragment " + href);
      }
    }
  }
});

test("GitHub Pages configuration keeps the mastercoin.org custom domain", () => {
  assert.equal(fs.readFileSync(path.join(PUBLIC_DIR, "CNAME"), "utf8"), "mastercoin.org\n");
  assert.ok(fs.existsSync(path.join(PUBLIC_DIR, ".nojekyll")));
  assert.equal(fs.readFileSync(path.join(PUBLIC_DIR, "robots.txt"), "utf8"), "User-agent: *\nAllow: /\n");
  assert.match(fs.readFileSync(path.join(PUBLIC_DIR, "download.html"), "utf8"),
    /http-equiv="refresh" content="0; url=https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core\/releases"/);
});

test("shared footers include GitHub and Discord icon links", () => {
  for (const [page, content] of [["index.html", indexHtml], ["contributors.html", html]]) {
    const footer = content.match(/<footer[\s\S]*?<\/footer>/)?.[0];
    assert.ok(footer, page);
    const social = footer.match(/<div class="footer-social">([\s\S]*?)<\/div>/)?.[1];
    assert.ok(social, page + " missing footer social links");
    const links = [...social.matchAll(/<a class="footer-social-link"([^>]*)>([\s\S]*?)<\/a>/g)];
    assert.equal(links.length, 2, page);
    const expected = [
      ["https://github.com/mastercoin-MSC", "Mastercoin on GitHub"],
      ["https://discord.gg/MDj3gHpMA9", "Mastercoin Discord"],
    ];
    links.forEach(([, attrs, inner], i) => {
      assert.ok(attrs.includes('href="' + expected[i][0] + '"'), page);
      assert.ok(attrs.includes('aria-label="' + expected[i][1] + '"'), page);
      assert.ok(attrs.includes('target="_blank"'), page);
      assert.match(attrs, /rel="[^"]*\bnoopener\b[^"]*"/, page);
      assert.match(inner, /<svg[^>]*fill="currentColor"[^>]*aria-hidden="true"/, page);
    });
    }
});

test("homepage contribute section explains how to contribute", () => {
  const contribute = indexHtml.match(/<section[^>]*id="contribute"[\s\S]*?<\/section>/)?.[0];
  assert.ok(contribute);
  for (const target of [
    "/blob/main/doc/mastercoin/FIRST-PR.md",
    "/labels/good%20first%20issue",
    "/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md",
    "/mastercoin-core/pulls",
    "/blob/main/SECURITY.md",
    "/mastercoin-core/discussions",
    "https://discord.gg/MDj3gHpMA9",
  ]) assert.ok(contribute.includes(target), "missing " + target);
  const contributorLinks = [...contribute.matchAll(/<a\b[^>]*href="([^"]*contributors\.html[^"]*)"[^>]*>([\s\S]*?)<\/a>/g)];
  assert.equal(contributorLinks.length, 1);
  assert.equal(contributorLinks[0][1], "contributors.html");
  assert.equal(contributorLinks[0][2], "View Hall of Contributors");
  assert.doesNotMatch(contribute, /981,797|\/pull\/263/);
});

test("contributors distinguish David and Bernardo Johnston and omit unidentified or shared project accounts", () => {
  const quantum = section("quantum");
  assert.match(quantum, /<article class="placard feature" id="bernardo-johnston">/);
  assert.match(quantum, /Bernardo Johnston/);
  assert.doesNotMatch(html, /David Johnston \(Bernardo\)|Unnamed git author|github\.com\/mastercoin-security/);
});

test("recorded award links to the original signed record and pending timestamp", async () => {
  const { createHash } = await import("node:crypto");
  const awards = section("recorded-awards");
  const dir = "contributors/awards/2027-001-alexis/";
  for (const name of ["alexis-award-record.json", "alexis-award-record.json.asc", "alexis-award-record.json.ots"]) {
    assert.ok(awards.includes('href="' + dir + name + '"'), name);
    assert.ok(fs.existsSync(path.join(PUBLIC_DIR, dir, name)), name);
  }
  const record = fs.readFileSync(path.join(PUBLIC_DIR, dir, "alexis-award-record.json"));
  assert.equal(createHash("sha256").update(record).digest("hex"), "7b715cca14127aabc232ac35fdf6ca57dd020a9d708a816c2af094677e47d4a9");
  assert.match(awards, /Promised/);
  assert.match(awards, /timestamped, Bitcoin confirmation pending/);
});
