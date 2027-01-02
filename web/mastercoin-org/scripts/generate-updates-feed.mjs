#!/usr/bin/env node
/**
 * Build-time generator for the Mastercoin Updates Atom feed.
 *
 * Zero dependencies. Reads the post pages in public/updates/, so the deployed
 * feed is a static file.
 *
 * Usage:
 *   node web/mastercoin-org/scripts/generate-updates-feed.mjs          # update feed.xml
 *   node web/mastercoin-org/scripts/generate-updates-feed.mjs --check  # verify feed.xml is up to date
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const UPDATES_DIR = path.resolve(__dirname, "..", "public", "updates");
const TARGET_FEED = path.join(UPDATES_DIR, "feed.xml");
const SITE_URL = "https://mastercoin.org";

function escapeXml(str) {
  return str
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function decodeHtml(str) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };
  return str.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, entity) => {
    if (entity[0] === "#") {
      const code = entity[1].toLowerCase() === "x"
        ? parseInt(entity.slice(2), 16)
        : parseInt(entity.slice(1), 10);
      return String.fromCodePoint(code);
    }
    const value = named[entity.toLowerCase()];
    if (value === undefined) throw new Error("Unsupported HTML entity: " + whole);
    return value;
  });
}

export function readIssues(updatesDir = UPDATES_DIR) {
  const issues = [];
  const numbers = new Set();
  for (const file of fs.readdirSync(updatesDir)) {
    if (file === "index.html" || !file.endsWith(".html")) continue;
    const match = file.match(/^(\d{3,})-[a-z0-9]+(?:-[a-z0-9]+)*\.html$/);
    if (!match) throw new Error("Unexpected updates page name: " + file);

    const html = fs.readFileSync(path.join(updatesDir, file), "utf8");
    const number = Number(match[1]);
    if (number < 1 || numbers.has(number)) throw new Error("Invalid or duplicate issue number: " + file);
    numbers.add(number);

    const required = (regex, label) => {
      const found = html.match(regex);
      const value = found ? decodeHtml(found[1]).replace(/\s+/g, " ").trim() : "";
      if (!value) throw new Error(file + ": missing " + label);
      return value;
    };
    const title = required(/<h1>([^<]*)<\/h1>/, "h1 headline");
    const date = required(/<p class="updates-byline">[^<]*(?:<a\b[^>]*>)?<time datetime="([^"]+)">/, "byline date");
    const summary = required(/<meta name="description" content="([^"]*)">/, "summary");
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$/.test(date) || Number.isNaN(Date.parse(date))) {
      throw new Error(file + ": invalid date " + date);
    }
    const day = date.slice(0, 10);
    if (new Date(day + "T00:00:00Z").toISOString().slice(0, 10) !== day) {
      throw new Error(file + ": invalid date " + date);
    }
    const byline = required(/<p class="updates-byline">([^<]*)(?:<a\b[^>]*>)?<time/, "byline category");
    const category = byline.split("·")[0].trim();
    if (!["Post", "Announcement", "Release notes"].includes(category)) {
      throw new Error(file + ": unknown category " + category);
    }
    issues.push({ number, file, title, date, summary, category, url: SITE_URL + "/updates/" + file });
  }
  if (issues.length === 0) throw new Error("No updates issues found in " + updatesDir);
  return issues.sort((a, b) => Date.parse(b.date) - Date.parse(a.date) || b.number - a.number);
}

export function buildFeed(issues) {
  const lines = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="en">',
    "  <title>Mastercoin Updates</title>",
    "  <subtitle>Posts, announcements and release notes from Mastercoin.</subtitle>",
    "  <id>" + SITE_URL + "/updates/</id>",
    '  <link rel="self" type="application/atom+xml" href="' + SITE_URL + '/updates/feed.xml"/>',
    '  <link rel="alternate" type="text/html" href="' + SITE_URL + '/updates/"/>',
    "  <updated>" + issues[0].date + "</updated>",
    "  <author><name>Mastercoin</name></author>",
  ];
  for (const issue of issues) {
    lines.push(
      "  <entry>",
      "    <title>" + escapeXml(issue.title) + "</title>",
      "    <id>" + escapeXml(issue.url) + "</id>",
      '    <link rel="alternate" type="text/html" href="' + escapeXml(issue.url) + '"/>',
      "    <published>" + issue.date + "</published>",
      "    <updated>" + issue.date + "</updated>",
      '    <category term="' + escapeXml(issue.category) + '"/>',
      '    <summary type="text">' + escapeXml(issue.summary) + "</summary>",
      "  </entry>",
    );
  }
  lines.push("</feed>", "");
  return lines.join("\n");
}

// GitHub Pages cannot issue HTTP redirects. Keep the old unpublished-draft
// /digest/ feed address as an identical static alias.
const LEGACY_FEED = path.join(path.dirname(UPDATES_DIR), "digest", "feed.xml");

function main() {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--check")) {
    throw new Error("Usage: node web/mastercoin-org/scripts/generate-updates-feed.mjs [--check]");
  }
  const generated = buildFeed(readIssues());
  const targets = [TARGET_FEED, LEGACY_FEED];
  if (args[0] === "--check") {
    for (const target of targets) {
      const current = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : null;
      if (current !== generated) {
        console.error(path.relative(REPO_ROOT, target) + " is missing or out of date. Run: node web/mastercoin-org/scripts/generate-updates-feed.mjs");
        process.exitCode = 1;
        return;
      }
    }
    console.log("updates/feed.xml and digest/feed.xml are up to date.");
    return;
  }
  for (const target of targets) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, generated, "utf8");
    console.log("Updated " + path.relative(REPO_ROOT, target));
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
