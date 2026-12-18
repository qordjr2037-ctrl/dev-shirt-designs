# Dependency Vulnerability Audit (OSV) – npm & PyPI

Paste a `package.json`, `package-lock.json`, `requirements.txt` or a plain package list. The Actor checks every dependency against the [OSV.dev](https://osv.dev) open vulnerability database and returns each known advisory (GHSA, CVE, PYSEC, RUSTSEC, GO) with its severity and the lowest version that fixes it.

## What you get

| Field | Example |
|---|---|
| package / version | lodash 4.17.15 |
| vulnId / aliases | GHSA-35jh-r3h4-6jhm, CVE-2021-23337 |
| severity | HIGH |
| fixedIn | 4.17.21 |
| summary | Command Injection in lodash |
| url | https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm |

Choose **One row per vulnerable package** to get a short upgrade list instead: each vulnerable package with the single version that clears all of its advisories.

The `SUMMARY` record in the key-value store holds totals and the upgrade list, ready for a CI gate or a Slack message.

## Why use it

- No install, no token, no repository access. Paste text and run.
- Checks transitive dependencies when you give it `package-lock.json`.
- Ecosystems: npm, PyPI, Go, Maven, RubyGems, crates.io, NuGet, Packagist (use the package list for non-npm/PyPI).
- Schedule it on Apify to get a weekly report for a project that is not on GitHub.

## Input example

```json
{
  "packageJson": "{\"dependencies\":{\"lodash\":\"4.17.15\",\"minimist\":\"1.2.0\"}}",
  "requirementsTxt": "requests==2.19.0\nDjango==3.2.0",
  "minSeverity": "MODERATE",
  "outputMode": "advisories"
}
```

## Limits

Versions are read as written. A range like `^4.17.0` is checked at 4.17.0, so give `package-lock.json` for exact installed versions. Data comes from OSV.dev (GitHub Advisory Database, PyPA, Go, RustSec and others) under their open licenses.

## Related

- GitHub Action with the same data and per-package fix guides: [patchpilot-audit-action](https://github.com/qordjr2037-ctrl/patchpilot-audit-action)
