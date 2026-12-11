"use strict";
// Step-summary + console reporting. Wording follows Camber claim rules:
// a KEV/EUVD match is a TRIAGE trigger under CRA Art. 14, not an automatic
// filing; the clock starts on awareness of active exploitation in your own
// product; ENISA packets are drafts the manufacturer files manually.

function triageNote() {
  return [
    "> **Triage, not an automatic filing.** A match means the vulnerability is listed as actively exploited (CISA KEV / ENISA EUVD).",
    "> Under EU CRA Article 14, the 24-hour early-warning clock starts when you become aware of active exploitation **in your own product** — verify whether the vulnerable code path is present and reachable in what you ship, then follow your incident process.",
    "> Any ENISA Single Reporting Platform packet is a draft you review and submit manually; Camber never files on your behalf.",
  ].join("\n");
}

function buildSummary({ components, matches, lockfilesUsed, warnings }) {
  const kevCount = new Set(matches.filter((m) => m.kev).map((m) => `${m.component.name}@${m.component.version}`)).size;
  const euvdCount = new Set(matches.filter((m) => m.euvd).map((m) => `${m.component.name}@${m.component.version}`)).size;
  const lines = [];
  lines.push("## Camber CRA Guard — SBOM + exploited-vulnerability check");
  lines.push("");
  lines.push(`- Lockfiles parsed: ${lockfilesUsed.length ? lockfilesUsed.map((f) => `\`${f}\``).join(", ") : "none found"}`);
  lines.push(`- Components in SBOM: **${components.length}**`);
  lines.push(`- Components matching CISA KEV: **${kevCount}**`);
  lines.push(`- Components matching ENISA EUVD: **${euvdCount}**`);
  for (const w of warnings) lines.push(`- ⚠️ ${w}`);
  lines.push("");
  if (matches.length === 0) {
    lines.push("✅ No component matches an actively exploited vulnerability in CISA KEV or ENISA EUVD at check time.");
    lines.push("");
    lines.push("That is a point-in-time technical check, not a guarantee: new exploited vulnerabilities are added to both catalogs continuously, which is what continuous monitoring is for.");
  } else {
    lines.push(`### ⚠️ TRIAGE REQUIRED — ${matches.length} actively exploited match(es)`);
    lines.push("");
    lines.push("| Component | Version | CVE | Catalogs | Added |");
    lines.push("|---|---|---|---|---|");
    for (const m of matches) {
      const catalogs = [m.kev ? "CISA KEV" : null, m.euvd ? `ENISA EUVD${m.euvd.euvdId ? ` (${m.euvd.euvdId})` : ""}` : null]
        .filter(Boolean)
        .join(" + ");
      const added = (m.kev && m.kev.dateAdded) || (m.euvd && m.euvd.dateAdded) || "—";
      lines.push(`| \`${m.component.name}\` | ${m.component.version} | ${m.cveId} | ${catalogs} | ${added} |`);
    }
    lines.push("");
    lines.push(triageNote());
  }
  lines.push("");
  lines.push("---");
  lines.push(
    "Continuous monitoring of this baseline (daily SBOM diff, hourly exploited-vulnerability watch, draft ENISA packets) is available from [Camber](https://camber.omnilert.tech) — Baseline Evidence Pack $149 one-time, SMB $79/mo, Agency $199/mo."
  );
  lines.push("");
  lines.push("Continuous technical baseline monitoring. Not legal advice or a legal audit.");
  lines.push("");
  return lines.join("\n");
}

module.exports = { buildSummary, triageNote };
