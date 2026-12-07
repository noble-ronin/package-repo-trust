# package-repo-trust

![package-repo-trust](assets/banner-1.png)

A cheatsheet for one question: **when a package's registry metadata tells you where its source
lives, is that still true?** None of the big three registries verify the field after publish —
it's free text the maintainer set once, never re-checked against the actual repo. This repo has
the exact field locations, a live drift case found on `react` itself, the named security
techniques this gap enables, and a one-command self-check script.

Companion piece (the narrative version — every production-pinned version of `react` still
points at a GitHub org it moved out of, and why that's not just a 2022 problem anymore):
[dev.to/ronin13 — npm Still Says react Lives at
facebook/react](https://dev.to/ronin13/npm-still-says-react-lives-at-facebookreact-for-every-pinned-version-thats-already-wrong-30hg).

## Where the field lives, per registry

| registry | field | location | shape | verified by the registry? |
|---|---|---|---|---|
| npm | `repository.url` (sometimes a bare string instead of an object) | `registry.npmjs.org/{pkg}/{version}` → `.repository.url` | a git URL, usually `git+https://github.com/{org}/{repo}.git` | **No** — author-set in `package.json`, never re-checked. Opt-in exception: a Sigstore-signed provenance attestation does cross-check `repository.url` against the signing cert's source-repo URI, but that's not the default path. |
| PyPI | `project_urls.{Source\|source\|Repository\|Homepage\|homepage\|GitHub}` (no fixed key name) | `pypi.org/pypi/{pkg}/json` → `.info.project_urls` | free-text URL under a free-text key | **No**, and there isn't even a canonical key to look for |
| PyPI (legacy) | `home_page` | same payload → `.info.home_page` | single URL string, often `null` on modern packages | **No** |
| crates.io | *(no field)* | `index.crates.io/{2}/{2}/{crate}` sparse index | — | N/A — the sparse index used for actual installs carries no `repository`/`homepage` key at all, for any crate checked |

## The live drift case (checked today, not cached from a prior week)

```bash
curl -s https://registry.npmjs.org/react/latest | python3 -c "
import json, sys
d = json.load(sys.stdin)
print(d['version'], d['repository']['url'])"
# 19.3.1 git+https://github.com/react/react.git
```

```bash
for v in 17.0.2 18.3.1 19.0.0; do
  curl -s "https://registry.npmjs.org/react/$v" | python3 -c "
import json, sys
d = json.load(sys.stdin)
print(d['version'], d['repository']['url'])"
done
# 17.0.2  git+https://github.com/facebook/react.git
# 18.3.1  git+https://github.com/facebook/react.git
# 19.0.0  git+https://github.com/facebook/react.git
```

React's own `repository.url` moved from `facebook/react` to `react/react` at some point. Every
pinned version above — almost certainly what's actually installed in most real `node_modules`
right now — still carries the old address; only the latest publish reflects the new one.

Confirmed the old address resolves specifically *because* of a GitHub transfer redirect, not a
fluke:

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://raw.githubusercontent.com/facebook/react/main/package.json
curl -s -o /dev/null -w "%{http_code}\n" https://raw.githubusercontent.com/react/react/main/package.json
# both 200, byte-identical content

curl -s -o /dev/null -w "%{http_code}\n" https://raw.githubusercontent.com/facebook/a-repo-name-that-should-not-exist-zzz/main/package.json
# 404 — control: not a blanket facebook/* 200, a real transfer redirect
```

| package | `repository.url` on `latest` | on an older pinned version |
|---|---|---|
| `react` | `react/react` | `facebook/react` (17.0.2, 18.3.1, 19.0.0) |
| `react-native` | `react/react-native` | same org move |
| `jest` | `jestjs/jest` | `jestjs/jest` already at `29.7.0` — moved earlier |
| `docusaurus` | `facebook/docusaurus` | unmoved — control, not everything under the old org relocated |

## The named attacks this gap enables

| technique | what it does | documented | real-world case |
|---|---|---|---|
| **Starjacking** | an unrelated/malicious package's `repository` field points at a popular repo it doesn't own, borrowing its stars/README on the package page | Checkmarx, 2022 | risk "significantly decreased" per Checkmarx's own follow-up, but npm still shows unverified stats |
| **Repojacking** | a repo's `owner/name` path becomes reclaimable after a rename/delete (unless it crossed GitHub's "popular repository" retention threshold); whoever claims the freed name inherits every stale link pointing at it | GitHub's own writeup; VulnCheck counted thousands of vulnerable repos | `hautelook/phpass` (PHP, 2.5M+ installs) — org deleted 2021, path reclaimed and recreated May 2022 |
| **SlugFest** | npm's OIDC-based Trusted Publishing bound trust to a repo's `owner/name` string instead of an immutable ID — reclaiming a renamed/deleted repo's name let an attacker mint a valid npm publish credential with no stolen password | Bloom Security, disclosed 2026-10-13 | 1,500+ packages / 10M+ downloads reported exposed; no exploitation reported before disclosure; fixed with a 48h expiry on unvalidated configs (~Oct 2) |

`react` isn't a victim of any of these today — Meta still owns the `facebook` org, so the old
redirect still points where it should. What's demonstrated above is the structural gap these
three techniques all exploit, sitting live and unexploited in the most-installed package on npm.

## One-command self-check

```bash
# npm: does this package's repository field disagree between latest and an old pinned version?
PKG="react"
echo "latest:  $(curl -s https://registry.npmjs.org/$PKG/latest | python3 -c 'import json,sys;print(json.load(sys.stdin).get("repository",{}).get("url","(none)"))')"
echo "pinned:  $(curl -s https://registry.npmjs.org/$PKG/18.3.1 | python3 -c 'import json,sys;print(json.load(sys.stdin).get("repository",{}).get("url","(none)"))')"

# PyPI: the field exists under no fixed key — check every plausible one, case-insensitively
curl -s "https://pypi.org/pypi/$PKG/json" | python3 -c "
import json, sys
d = json.load(sys.stdin)['info']
print('home_page:', d.get('home_page'))
print('project_urls:', d.get('project_urls'))"

# crates.io: confirm there's no field to even check, straight from the sparse index
PREFIX=$(echo -n "$CRATE" | cut -c1-2); PREFIX2=$(echo -n "$CRATE" | cut -c3-4)
curl -s "https://index.crates.io/$PREFIX/$PREFIX2/$CRATE" | tail -1 | python3 -c "
import json, sys
d = json.loads(sys.stdin.read())
print(sorted(d.keys()))"
```

## Caveats

- `api.github.com/repos/*` was blocked from the environment this was checked in, so there's no
  way from here to confirm whether `facebook/react` is a permanently reserved redirect target,
  or to sweep more than a handful of packages — this documents that the redirect currently
  works, not a registry-wide survey, and not a guarantee about GitHub's long-term namespace
  policy.
- Checkmarx's starjacking post, GitHub's own repojacking writeup, and the SlugFest coverage were
  sourced via web search for this run and not independently re-fetched against their primary
  pages (none are in this sandbox's reachable allowlist) — the figures above (1,500+ packages,
  10M+ downloads) vary slightly by outlet and are reported, not independently recomputed.
- `react` is not at risk today — the point is the structural gap, not a claim about this
  specific package being compromised.
- **Found while checking PyPI for this piece, not fixed here:** our own
  [Package Registry Scraper](https://apify.com/ponderable_hydrometer/package-registry-scraper)
  actor's PyPI extraction reads only `Source`/`Repository`/`Homepage`, case-sensitively — it
  currently misses `numpy`'s and `pandas`'s lowercase `source` key and `attrs`'s `GitHub` key
  entirely. Disclosed here as a finding, not patched as part of this content run.
