# Camber CRA Guard

**Generate a CycloneDX 1.5 SBOM from your lockfiles and flag dependencies with actively exploited vulnerabilities (CISA KEV + ENISA EUVD) — on every push, with zero dependencies.**

Built by [OmniLertLab](https://omnilert.tech) as the free, open-source companion to [Camber](https://camber.omnilert.tech), continuous technical-baseline monitoring for the EU Cyber Resilience Act (CRA), European Accessibility Act (EAA), and EU AI Act Article 50.

## What it does

1. **Parses your lockfiles** — `package-lock.json` (v1/v2/v3), `yarn.lock` (classic + berry), `pnpm-lock.yaml` (v6/v9), `requirements.txt` (pinned entries). No install step, no dependencies, plain Node 20.
2. **Emits a CycloneDX 1.5 SBOM** (JSON) with package URLs (purl), versions, and licenses where the lockfile records them. Upload it as a build artifact or feed it to your own tooling.
3. **Checks every component against actively exploited vulnerabilities**: component → known CVEs via [OSV.dev](https://osv.dev), intersected with the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and the [ENISA EUVD](https://euvd.enisa.europa.eu) exploited-vulnerability list.
4. **Reports triage-first**: matches appear as workflow annotations and a step summary table, and are embedded in the SBOM's `vulnerabilities` section. Optionally fail the build.

## Usage

```yaml
name: CRA baseline
on: [push, pull_request]

jobs:
  cra-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: omnilertlab/camber-cra-guard@v1
        id: guard
        with:
          fail-on-kev: "false"   # warn only (default). Set "true" to gate merges.
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: ${{ steps.guard.outputs.sbom-path }}
```

### Inputs

| Input | Default | Description |
|---|---|---|
| `fail-on-kev` | `false` | Fail the workflow when a component matches an actively exploited vulnerability (KEV or EUVD). |
| `sbom-path` | `camber-sbom.cdx.json` | Where to write the CycloneDX 1.5 SBOM. |
| `lockfiles` | auto-detect | Comma-separated lockfile paths. Auto-detect looks for `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`. |
| `working-directory` | `.` | Directory to look for lockfiles in. |

### Outputs

| Output | Description |
|---|---|
| `sbom-path` | Path of the generated SBOM file. |
| `components` | Number of components in the SBOM. |
| `kev-matches` | Number of components matching a CISA KEV entry. |
| `euvd-matches` | Number of components matching an ENISA EUVD entry. |

## CRA Article 14 context — read this before you panic

The EU Cyber Resilience Act's Article 14 reporting obligations apply from **11 September 2026** (full CRA application 11 December 2027). Manufacturers of products with digital elements must report actively exploited vulnerabilities via the ENISA Single Reporting Platform: an early warning within 24 hours, a fuller notification within 72 hours, and a final report.

A match from this Action is a **triage trigger, not an automatic filing**:

- The 24-hour clock starts when you become aware of active exploitation **in your own product** — not merely because a dependency appears in a catalog.
- Verify whether the vulnerable code path is present and reachable in what you actually ship, and whether exploitation affects your product, then follow your incident process.
- Any ENISA reporting packet is a **draft you review and submit manually**. Camber never files on your behalf.

This Action gives you the technical baseline (SBOM + exploited-vulnerability watch at push time). It complements — does not replace — your vulnerability-handling process and qualified legal counsel.

## Continuous monitoring

A push-time check is a snapshot. New exploited vulnerabilities are added to KEV and EUVD continuously, including between your releases. [Camber](https://camber.omnilert.tech) monitors the baseline continuously — daily SBOM diffing, hourly exploited-vulnerability watch against your SBOMs, and draft ENISA packets ready for your review — alongside EAA accessibility and AI Act Article 50 disclosure monitoring in one subscription:

- **Baseline Evidence Pack** — $149 one-time
- **SMB** — $79/mo (5 domains/SBOMs)
- **Agency** — $199/mo (25 domains/SBOMs, white-label proof links)

## Notes & limitations

- `requirements.txt`: only pinned (`==`) entries can be inventoried exactly; unpinned requirements are counted and reported, never guessed.
- Vulnerability mapping uses OSV.dev; a component with no OSV record produces no matches. Feed outages degrade gracefully: the SBOM is still emitted and the skipped check is reported as a warning.
- Dev dependencies are included and tagged (`camber:dev`) — filter downstream if your product SBOM should exclude them.

## Development

```bash
npm test   # zero-dependency test suite (node --test)
```

Tests inject fixture feeds via `CAMBER_KEV_FILE` / `CAMBER_EUVD_FILE` / `CAMBER_OSV_FILE` environment variables; production runs always use the live public feeds.

## License

MIT © OmniLertLab

---

Continuous technical baseline monitoring. Not legal advice or a legal audit.
