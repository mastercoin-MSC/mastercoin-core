# mastercoin.org — Official Protocol Website

Zero-dependency static site for **mastercoin.org** (Sapphire Teal design system built around [`doc/mastercoin/assets/mastercoin-logo.svg`](../../doc/mastercoin/assets/mastercoin-logo.svg): `#063b52`, `#0066AC`, `#0A9FE3`).

## Site Guarantees

- **Zero external CDNs or npm dependencies:** Serves local HTML, CSS, vanilla JS, and official SVG/PNG brand assets only.
- **Strict CSP:** The homepage and Contributors page declare `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'` (zero `'unsafe-inline'`) in `<meta http-equiv="Content-Security-Policy">`. GitHub Pages ignores `public/_headers`, which remains only from the former Cloudflare setup.
- **Indexing:** `public/robots.txt` allows indexing on `mastercoin.org`.
- **Legacy download link:** `public/download.html` uses a static meta refresh to redirect to `mastercoin-core` releases.

## Source

The committed files in `public/` are the source of the website. Make website changes there through a pull request to `mastercoin-MSC/mastercoin-core`. `contributors.html` is hand-curated; the contributor generator leaves it unchanged unless it contains generated-block markers.

## Updates

public/updates/ holds the Updates index, individual posts, announcements and release notes. To add a post, copy the structure of public/updates/001-entering-2027.html to a new numbered file, such as 002-release-candidate.html. Its byline starts with Post, Announcement or Release notes. Add the newest post to the top of public/updates/index.html, then run node web/mastercoin-org/scripts/generate-updates-feed.mjs.

The old /digest/ addresses contain static redirects for GitHub Pages. /digest/feed.xml is an identical alias of /updates/feed.xml.

## Local Preview & Verification

```sh
node --check web/mastercoin-org/public/app.js
node web/mastercoin-org/scripts/generate-contributors.mjs --check
node web/mastercoin-org/scripts/generate-updates-feed.mjs --check
node --test web/mastercoin-org/test/updates_test.mjs
node --test web/mastercoin-org/test/contributors_test.mjs
node --test web/mastercoin-org/test/homepage_test.mjs
node --test web/mastercoin-org/test/deploy_drift_test.mjs
python3 -m http.server 8787 --directory web/mastercoin-org/public
```

## Deploy to GitHub Pages (`mastercoin.org`)

GitHub Pages serves **mastercoin.org** from the root of the `main` branch of [`mastercoin-MSC/mastercoin-org`](https://github.com/mastercoin-MSC/mastercoin-org). The committed files in `public/` here are the only source of truth; never edit the deployment repository directly.

Deployment is automatic. The [`deploy-mastercoin-org` workflow](../../.github/workflows/deploy-mastercoin-org.yml) in this repository runs on every push to `main` that touches `web/mastercoin-org/**` (or the workflow itself), and can also be started by hand from the Actions tab (`workflow_dispatch`, from `main` only). It first runs the site checks (`node --check`, the contributors generator in `--check` mode — `contributors.html` is hand-curated and is never regenerated — and the site and drift tests) in a job without secrets. A dependent deploy job then publishes to the deployment repository.

The deploy job runs in the `mastercoin-org-deploy` GitHub environment (restricted to `main`) and uses only its `MASTERCOIN_ORG_DEPLOY_KEY` secret: a write deploy key on `mastercoin-MSC/mastercoin-org`. It checks the deployment repository out over SSH with GitHub's host key pinned, and pushes normally (never force-pushes), so a concurrent change makes the push fail instead of being overwritten.

Publishing uses `rsync --delete` from `public/` to the deployment repository root. The sync always preserves the deployment repository's existing `CNAME` (verified to be `mastercoin.org` before and after), `.nojekyll`, `README.md`, and `.git`, and it does not publish `public/_headers` (GitHub Pages does not use it) or any symlink. Each deploy is one commit by `github-actions[bot]` whose message records the full mastercoin-core commit in a `Source-Commit:` trailer alongside a `Mastercoin-Org-Deploy: 1` trailer; if nothing changed, no commit is created. On the first deploy the workflow appends a note to the preserved deployment `README.md` pointing editors at this repository.

### Drift recovery

Before writing anything, the deploy job runs [`scripts/check-deploy-drift.mjs`](scripts/check-deploy-drift.mjs). It aborts with the offending commit hashes if `mastercoin-org` `main` has any commit after the approved baseline (`5f0aa0d10f6f3c7a49025bab7f4919ddb4b5a8a2`) that this workflow did not produce (checked by bot author/committer identity plus both commit-message trailers), or if that baseline is not an ancestor of the deployment `main`.

To recover: port the named edits into `web/mastercoin-org` here through a normal pull request, then have a maintainer update `APPROVED_BASELINE` in `scripts/check-deploy-drift.mjs` to the deployment repository commit that contains them, again through a reviewed core pull request. Re-run the workflow from `main` afterwards; do not hand-edit or force-push the deployment repository.

`mastercoin-MSC/mastercoin-core` uses its own GitHub Pages site for `wallet.mastercoin.org`, which is why `mastercoin.org` is hosted in a separate repository. The remaining `worker.js`, `wrangler.jsonc`, and `public/_headers` files belong to the former Cloudflare setup and do not deploy `mastercoin.org`.
