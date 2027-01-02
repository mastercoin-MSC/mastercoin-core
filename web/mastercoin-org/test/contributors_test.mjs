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
  assert.equal(
    fs.readFileSync(path.join(PUBLIC_DIR, "robots.txt"), "utf8"),
    "User-agent: *\nAllow: /\nSitemap: https://mastercoin.org/sitemap.xml\n"
  );
  const dl = fs.readFileSync(path.join(PUBLIC_DIR, "download.html"), "utf8");
  assert.match(dl, /https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core\/releases\/download\/v24\.1\.0rc1\//);
  assert.match(dl, /SHA256SUMS\.asc/);
  assert.match(dl, /href="\/pgp-release\.asc"/);
  assert.match(dl, /Content-Security-Policy/);
});

test("security, PGP keys, docs hub, fonts, OG cards, 404, status, and sitemap are present with zero symlinks", () => {
  execFileSync(process.execPath, [path.join(SITE_DIR, "scripts", "build-docs.mjs"), "--check"], { stdio: "pipe" });

  for (const rel of [
    ".well-known/security.txt",
    "pgp.asc",
    "pgp-release.asc",
    "pgp-updates.asc",
    "security.html",
    "download.html",
    "status.html",
    "status.js",
    "404.html",
    "sitemap.xml",
    "docs/index.html",
    "docs/docs.css",
    "docs/docs.js",
    "fonts/InterVariable.woff2",
    "fonts/JetBrainsMono-Regular.woff2",
    "fonts/JetBrainsMono-Medium.woff2",
    "fonts/OFL-1.1-LICENSE.txt",
    "og/default.png",
    "og/updates.png",
    "og/docs.png",
    "og/download.png",
    "og/security.png",
    "og/status.png",
    "og/contributors.png",
    "og/wallet.png",
    "og/signet.png",
    "og/faucet.png",
  ]) {
    assert.ok(fs.existsSync(path.join(PUBLIC_DIR, rel)), "missing public/" + rel);
  }

  const secTxt = fs.readFileSync(path.join(PUBLIC_DIR, ".well-known/security.txt"), "utf8");
  assert.match(secTxt, /Contact:\s*mailto:antonyvo@mastercoin\.org/);
  assert.match(secTxt, /Encryption:\s*https:\/\/mastercoin\.org\/pgp\.asc/);
  assert.match(secTxt, /Policy:\s*https:\/\/mastercoin\.org\/security\.html/);

  const pgpAll = fs.readFileSync(path.join(PUBLIC_DIR, "pgp.asc"), "utf8");
  assert.match(pgpAll, /BEGIN PGP PUBLIC KEY BLOCK/);
  assert.ok(fs.readFileSync(path.join(PUBLIC_DIR, "pgp-release.asc"), "utf8").includes("BEGIN PGP PUBLIC KEY BLOCK"));
  assert.ok(fs.readFileSync(path.join(PUBLIC_DIR, "pgp-updates.asc"), "utf8").includes("BEGIN PGP PUBLIC KEY BLOCK"));

  function walkNoSymlinks(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      assert.ok(!ent.isSymbolicLink(), "symlink forbidden in public/: " + path.join(dir, ent.name));
      if (ent.isDirectory()) walkNoSymlinks(path.join(dir, ent.name));
    }
  }
  walkNoSymlinks(PUBLIC_DIR);

  const docsHtml = fs.readdirSync(path.join(PUBLIC_DIR, "docs")).filter((f) => f.endsWith(".html")).map((f) => "docs/" + f);
  const allPages = [
    "index.html",
    "download.html",
    "security.html",
    "status.html",
    "contribute.html",
    "integrate.html",
    "contributors.html",
    "contributors/awards/2027-001-alexis/index.html",
    "contributors/awards/2027-002-alexis/index.html",
    "updates/index.html",
    "updates/001-entering-2027.html",
    "updates/002-phases-0-2-complete.html",
    ...docsHtml,
  ];
  for (const rel of allPages) {
    const content = fs.readFileSync(path.join(PUBLIC_DIR, rel), "utf8");
    assert.doesNotMatch(content, /<style\b|\sstyle\s*=/i, rel + " must have zero inline styles");
    assert.match(content, /<link rel="canonical" href="https:\/\/mastercoin\.org\//, rel + " missing canonical");
    assert.match(content, /property="og:title"/, rel + " missing og:title");
    assert.match(content, /property="og:image"/, rel + " missing og:image");
    assert.match(content, /name="twitter:card" content="summary_large_image"/, rel + " missing twitter:card");
    for (const [, href] of content.matchAll(/<(?:a|link|script|img)\b[^>]*?\s(?:href|src)="([^"]+)"/gi)) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
      const [targetAndQuery, fragment] = href.split("#");
      const target = targetAndQuery.split("?")[0];
      let file = target === "/"
        ? path.join(PUBLIC_DIR, "index.html")
        : target.startsWith("/")
          ? path.join(PUBLIC_DIR, target.slice(1))
          : path.resolve(PUBLIC_DIR, path.dirname(rel), target || path.basename(rel));
      if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
      assert.ok(fs.existsSync(file), rel + ": missing local target " + href);
      if (fragment && file.endsWith(".html")) {
        const linked = fs.readFileSync(file, "utf8");
        assert.ok(linked.includes('id="' + fragment + '"'), rel + ": missing fragment " + href);
      }
    }
  }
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

test("recorded award links to the Mastercoin Record viewer and confirmed Bitcoin #982,651 OTS proof", async () => {
  const { createHash } = await import("node:crypto");
  const awards = section("recorded-awards");
  const dir = "contributors/awards/2027-001-alexis/";
  assert.ok(awards.includes('href="' + dir + '"'), "missing viewer page link on contributors.html");
  for (const name of ["alexis-award-record.json", "alexis-award-record.json.asc", "alexis-award-record.json.ots"]) {
    assert.ok(awards.includes('href="' + dir + name + '"'), name);
    assert.ok(fs.existsSync(path.join(PUBLIC_DIR, dir, name)), name);
  }
  const record = fs.readFileSync(path.join(PUBLIC_DIR, dir, "alexis-award-record.json"));
  assert.equal(createHash("sha256").update(record).digest("hex"), "7b715cca14127aabc232ac35fdf6ca57dd020a9d708a816c2af094677e47d4a9");
  const otsProof = fs.readFileSync(path.join(PUBLIC_DIR, dir, "alexis-award-record.json.ots"));
  assert.ok(otsProof.includes(Buffer.from("0588960d73d71901", "hex")), "OTS proof must contain BitcoinBlockHeaderAttestation");
  assert.match(awards, /Promised/);
  assert.match(awards, /anchored in Bitcoin block 982,651/);
  const viewerJs = fs.readFileSync(path.join(PUBLIC_DIR, "contributors/awards/award-viewer.js"), "utf8");
  assert.doesNotMatch(viewerJs, /\.innerHTML\s*=|https?:\/\//);
});

test("chained award 2027-002-alexis links to 2027-001 via exact SHA-256 and passes strict CSP and viewer checks", async () => {
  const { createHash, webcrypto } = await import("node:crypto");
  const vm = await import("node:vm");

  const awards = section("recorded-awards");
  const dir1 = "contributors/awards/2027-001-alexis/";
  const dir2 = "contributors/awards/2027-002-alexis/";

  const raw1 = fs.readFileSync(path.join(PUBLIC_DIR, dir1, "alexis-award-record.json"));
  const raw2 = fs.readFileSync(path.join(PUBLIC_DIR, dir2, "alexis-award-record.json"));
  const sha1 = createHash("sha256").update(raw1).digest("hex");
  const sha2 = createHash("sha256").update(raw2).digest("hex");

  const rec2 = JSON.parse(raw2.toString("utf8"));
  assert.equal(rec2.schema, "mastercoin.records/recognition/v1");
  assert.equal(rec2.record_type, "contributor-recognition");
  assert.equal(rec2.state, "recorded");
  assert.equal(rec2.issued, "2027-01-02");
  assert.equal(rec2.signature, null);
  assert.equal(rec2.prev, sha1, "2027-002 prev must equal sha256(2027-001) bit-for-bit");
  assert.equal(rec2.recipient.github, "hypothesis-next");
  assert.equal(rec2.award, null);
  assert.equal(rec2.delivery, null);
  assert.ok(!raw2.toString("utf8").endsWith("\n"), "canonical JSON must have no trailing newline");

  const sortRec = (val) => {
    if (Array.isArray(val)) return val.map(sortRec);
    if (val && typeof val === "object") {
      return Object.fromEntries(Object.keys(val).sort().map((k) => [k, sortRec(val[k])]));
    }
    return val;
  };
  assert.equal(
    raw2.toString("utf8"),
    JSON.stringify(sortRec(rec2)),
    "2027-002 JSON must be exact canonical sorted-keys compact JSON"
  );

  // Check contributors.html placard, 2027-002 index.html, ux.js, and sitemap.xml
  assert.match(awards, /id="award-2027-002-alexis"/);
  assert.match(awards, /id="award-2027-001-alexis"/);
  assert.ok(awards.includes('href="' + dir2 + '"'), "contributors.html missing 2027-002 viewer link");
  assert.ok(awards.includes('href="' + dir2 + 'alexis-award-record.json"'), "contributors.html missing 2027-002 JSON link");
  assert.ok(awards.includes(sha2), "contributors.html missing exact 2027-002 SHA-256");

  const html2 = fs.readFileSync(path.join(PUBLIC_DIR, dir2, "index.html"), "utf8");
  assert.match(html2, /http-equiv="Content-Security-Policy"/i);
  assert.doesNotMatch(html2, /unsafe-inline|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.ok(html2.includes('data-record="alexis-award-record.json"'));
  assert.ok(html2.includes('data-prev-record="../2027-001-alexis/alexis-award-record.json"'));
  assert.ok(html2.includes('data-ots=""'));
  assert.ok(html2.includes('data-expected-sha="' + sha2 + '"'), "2027-002 index.html data-expected-sha mismatch");
  assert.ok(html2.includes('id="verify-sha-val">' + sha2 + "<"), "2027-002 index.html #verify-sha-val mismatch");
  assert.ok(html2.includes('id="verify-prev-val">' + sha1 + "<"), "2027-002 index.html #verify-prev-val mismatch");
  assert.ok(html2.includes('id="verify-prev-status"'));
  assert.ok(html2.includes('id="verify-prev-detail"'));

  const uxJs = fs.readFileSync(path.join(PUBLIC_DIR, "ux.js"), "utf8");
  assert.ok(uxJs.includes("Recognition 2027-002 — Alexis"), "ux.js missing Recognition 2027-002 Cmd+K entry");
  assert.ok(uxJs.includes("/contributors/awards/2027-002-alexis/"), "ux.js missing 2027-002 href");
  assert.doesNotMatch(uxJs, /\.innerHTML\s*=/);

  const viewerJs = fs.readFileSync(path.join(PUBLIC_DIR, "contributors/awards/award-viewer.js"), "utf8");
  assert.doesNotMatch(viewerJs, /\.innerHTML\s*=|https?:\/\//);

  // Behavioral verification of award-viewer.js in an isolated VM with real Web Crypto
  async function runViewerScenario({ attrs, files }) {
    const nodes = new Map();
    const makeNode = (id, nodeAttrs = {}) => ({
      id,
      textContent: "",
      className: "",
      getAttribute: (k) => (k in nodeAttrs ? nodeAttrs[k] : null),
      addEventListener: () => {},
    });
    nodes.set("verify-panel", makeNode("verify-panel", attrs));
    for (const id of [
      "verify-sha-status",
      "verify-sha-val",
      "verify-prev-status",
      "verify-prev-val",
      "verify-prev-detail",
      "verify-ots-status",
      "verify-ots-detail",
      "verify-merkle-root",
      "raw-json-pre",
      "btn-verify-record",
    ]) {
      nodes.set(id, makeNode(id));
    }

    const sandbox = {
      window: { crypto: webcrypto, TextDecoder },
      document: {
        readyState: "complete",
        getElementById: (id) => nodes.get(id) || null,
        addEventListener: () => {},
      },
      fetch: async (url) => {
        if (!(url in files)) return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
        const buf = files[url];
        return {
          ok: true,
          status: 200,
          arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        };
      },
      Uint8Array,
      TextDecoder,
      Number,
      Math,
      Error,
      String,
      JSON,
    };
    vm.runInNewContext(viewerJs, sandbox);
    for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 5));
    return nodes;
  }

  // (a) Valid 2027-002 chained record with pending OTS stamp
  const okChain = await runViewerScenario({
    attrs: {
      "data-record": "alexis-award-record.json",
      "data-prev-record": "../2027-001-alexis/alexis-award-record.json",
      "data-ots": "",
      "data-expected-sha": sha2,
    },
    files: {
      "alexis-award-record.json": raw2,
      "../2027-001-alexis/alexis-award-record.json": raw1,
    },
  });
  assert.equal(okChain.get("verify-sha-status").textContent, "✓ Verified match");
  assert.equal(okChain.get("verify-sha-val").textContent, sha2);
  assert.equal(okChain.get("verify-prev-status").textContent, "✓ Chain link verified");
  assert.equal(okChain.get("verify-prev-val").textContent, sha1);
  assert.equal(okChain.get("verify-ots-status").textContent, "Pending OTS stamp");
  assert.match(okChain.get("verify-ots-status").className, /verify-pill-pending/);

  // (b) Tampered previous record must fail chain verification cleanly
  const badChain = await runViewerScenario({
    attrs: {
      "data-record": "alexis-award-record.json",
      "data-prev-record": "../2027-001-alexis/alexis-award-record.json",
      "data-ots": "",
      "data-expected-sha": sha2,
    },
    files: {
      "alexis-award-record.json": raw2,
      "../2027-001-alexis/alexis-award-record.json": Buffer.from('{"tampered":true}', "utf8"),
    },
  });
  assert.equal(badChain.get("verify-prev-status").textContent, "✕ Prev hash mismatch");
  assert.match(badChain.get("verify-prev-status").className, /verify-pill-err/);

  // (c) 2027-001 genesis record + confirmed Bitcoin #982,651 OTS remains 100% intact
  const ots1 = fs.readFileSync(path.join(PUBLIC_DIR, dir1, "alexis-award-record.json.ots"));
  const okGenesis = await runViewerScenario({
    attrs: {
      "data-record": "alexis-award-record.json",
      "data-ots": "alexis-award-record.json.ots",
      "data-expected-sha": sha1,
      "data-expected-height": "982651",
      "data-expected-merkle": "95e24ef4ff2889bff016d2159ea58c6437e92ca96a910a16f3791ce3395efecb",
    },
    files: {
      "alexis-award-record.json": raw1,
      "alexis-award-record.json.ots": ots1,
    },
  });
  assert.equal(okGenesis.get("verify-sha-status").textContent, "✓ Verified match");
  assert.equal(okGenesis.get("verify-ots-status").textContent, "✓ Confirmed in BTC #982,651");
  assert.equal(
    okGenesis.get("verify-merkle-root").textContent,
    "95e24ef4ff2889bff016d2159ea58c6437e92ca96a910a16f3791ce3395efecb"
  );
});

test("wow-upgrade assets, telemetry, local SHA verifier, same-tab doors, and drift baseline are wired", () => {
  const uxJs = fs.readFileSync(path.join(PUBLIC_DIR, "ux.js"), "utf8");
  const verifyJs = fs.readFileSync(path.join(PUBLIC_DIR, "verify-download.js"), "utf8");
  const downloadHtml = fs.readFileSync(path.join(PUBLIC_DIR, "download.html"), "utf8");
  const driftScript = fs.readFileSync(path.join(SITE_DIR, "scripts", "check-deploy-drift.mjs"), "utf8");

  assert.doesNotMatch(uxJs, /\.innerHTML\s*=/);
  assert.doesNotMatch(verifyJs, /\.innerHTML\s*=|fetch\(/);
  assert.ok(downloadHtml.includes('id="sha-dropzone"'), "download.html missing #sha-dropzone");
  assert.ok(downloadHtml.includes('src="/verify-download.js'), "download.html missing /verify-download.js");
  assert.ok(indexHtml.includes('id="hero-telemetry"'), "index.html missing #hero-telemetry");
  assert.ok(indexHtml.includes("LIVE TODAY · 2027"), "index.html #status must reflect 2027");
  assert.doesNotMatch(indexHtml, /LIVE TODAY · 2026/, "stale 2026 status badge on index.html");
  assert.ok(indexHtml.includes('data-mode="live"'), "index.html inspector missing Live on Signet tab");

  const doors = indexHtml.match(/<section class="doors"[\s\S]*?<\/section>/)?.[0] || "";
  assert.ok(doors, "index.html missing .doors section");
  for (const [, attrs] of doors.matchAll(/<a\b([^>]*href="https:\/\/[^"]*\.mastercoin\.org[^"]*"[^>]*)>/gi)) {
    assert.doesNotMatch(attrs, /target="_blank"/i, "same-origin *.mastercoin.org door must open same tab: " + attrs);
  }

  assert.ok(
    driftScript.includes('APPROVED_BASELINE = "af0d3293eaef5b9b61925df3fa895cc5b44ea8d8"'),
    "check-deploy-drift.mjs APPROVED_BASELINE must be bumped to af0d3293"
  );
  const walletCss = fs.readFileSync(path.join(SITE_DIR, "..", "mastercoin-wallet", "styles.css"), "utf8");
  assert.match(walletCss, /\.brand-link[\s\S]*?text-decoration:\s*none/i, "wallet .brand-link must remove underline");

  assert.ok(fs.existsSync(path.join(PUBLIC_DIR, "llms.txt")), "missing public/llms.txt");
  const sitemap = fs.readFileSync(path.join(PUBLIC_DIR, "sitemap.xml"), "utf8");
  const renderedDocs = fs.readdirSync(path.join(PUBLIC_DIR, "docs")).filter((f) => f.endsWith(".html") && f !== "index.html");
  assert.equal(renderedDocs.length, 27, "expected 27 rendered doc pages");
  for (const docFile of renderedDocs) {
    assert.ok(sitemap.includes("https://mastercoin.org/docs/" + docFile), "sitemap missing docs/" + docFile);
  }
  const statusJs = fs.readFileSync(path.join(PUBLIC_DIR, "status.js"), "utf8");
  assert.doesNotMatch(statusJs, /\.innerHTML\s*=/, "status.js must not use innerHTML");
  assert.ok(statusJs.includes("faucet.mastercoin.org/status"), "status.js must poll faucet status");
});
