"use strict";
// Camber CRA Guard — zero-dependency GitHub Action.
// Generates a CycloneDX 1.5 SBOM from lockfiles and flags components whose
// known vulnerabilities are listed as actively exploited (CISA KEV + ENISA
// EUVD), for EU CRA Article 14 triage. https://camber.omnilert.tech
const fs = require("fs");
const path = require("path");
const { PARSERS, dedupe } = require("./lib/parsers");
const { loadKev, loadEuvd, loadOsvVulns, matchExploited } = require("./lib/feeds");
const { buildSbom } = require("./lib/sbom");
const { buildSummary } = require("./lib/report");

function input(name, fallback) {
  // GitHub sets INPUT_<NAME> (uppercased, spaces -> underscores, dashes kept).
  const v = process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === undefined || v === "" ? fallback : v;
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--fail-on-kev") args.failOnKev = true;
    else if (a === "--sbom-path") args.sbomPath = argv[++i];
    else if (a === "--lockfiles") args.lockfiles = argv[++i];
    else if (a === "--working-directory") args.workingDirectory = argv[++i];
  }
  return args;
}

function setOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  }
}

function annotate(level, msg) {
  if (process.env.GITHUB_ACTIONS) console.log(`::${level}::${msg}`);
  else console.log(`${level.toUpperCase()}: ${msg}`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const failOnKev = args.failOnKev ?? /^true$/i.test(input("fail-on-kev", "false"));
  const sbomPath = args.sbomPath ?? input("sbom-path", "camber-sbom.cdx.json");
  const workingDirectory = args.workingDirectory ?? input("working-directory", ".");
  const lockfilesInput = args.lockfiles ?? input("lockfiles", "");

  const candidates = lockfilesInput
    ? lockfilesInput.split(",").map((s) => s.trim()).filter(Boolean)
    : Object.keys(PARSERS);
  const warnings = [];
  const lockfilesUsed = [];
  let components = [];

  for (const rel of candidates) {
    const full = path.join(workingDirectory, rel);
    const base = path.basename(rel);
    const parser = PARSERS[base];
    if (!parser) {
      warnings.push(`No parser for \`${rel}\` — supported: ${Object.keys(PARSERS).join(", ")}.`);
      continue;
    }
    if (!fs.existsSync(full)) {
      if (lockfilesInput) warnings.push(`Lockfile not found: \`${rel}\`.`);
      continue;
    }
    try {
      const parsed = parser(fs.readFileSync(full, "utf8"));
      if (parsed.unpinned) {
        warnings.push(`\`${rel}\`: ${parsed.unpinned} unpinned requirement(s) skipped — pin versions (==) for a complete SBOM.`);
      }
      components = components.concat(parsed);
      lockfilesUsed.push(rel);
    } catch (e) {
      warnings.push(`Failed to parse \`${rel}\`: ${e.message}`);
    }
  }
  components = dedupe(components);

  let rootName = null;
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(workingDirectory, "package.json"), "utf8"));
    rootName = pkg.name || null;
  } catch { /* optional */ }

  // Feeds: degrade gracefully — SBOM is always emitted.
  let kev = new Map(), euvd = new Map(), osvVulns = new Map();
  const [kevRes, euvdRes, osvRes] = await Promise.allSettled([
    loadKev(),
    loadEuvd(),
    loadOsvVulns(components),
  ]);
  if (kevRes.status === "fulfilled") kev = kevRes.value;
  else warnings.push(`CISA KEV feed unavailable (${kevRes.reason.message}) — KEV check skipped this run.`);
  if (euvdRes.status === "fulfilled") euvd = euvdRes.value;
  else warnings.push(`ENISA EUVD feed unavailable (${euvdRes.reason.message}) — EUVD check skipped this run.`);
  if (osvRes.status === "fulfilled") osvVulns = osvRes.value;
  else warnings.push(`OSV.dev unavailable (${osvRes.reason.message}) — vulnerability mapping skipped this run.`);

  const matches = matchExploited(components, osvVulns, kev, euvd);
  const sbom = buildSbom(components, matches, { rootName });
  fs.mkdirSync(path.dirname(path.resolve(sbomPath)), { recursive: true });
  fs.writeFileSync(sbomPath, JSON.stringify(sbom, null, 2) + "\n");

  const kevComponents = new Set(matches.filter((m) => m.kev).map((m) => `${m.component.name}@${m.component.version}`));
  const euvdComponents = new Set(matches.filter((m) => m.euvd).map((m) => `${m.component.name}@${m.component.version}`));

  const summary = buildSummary({ components, matches, lockfilesUsed, warnings });
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  console.log(summary);

  setOutput("sbom-path", sbomPath);
  setOutput("components", String(components.length));
  setOutput("kev-matches", String(kevComponents.size));
  setOutput("euvd-matches", String(euvdComponents.size));

  for (const m of matches) {
    const catalogs = [m.kev ? "CISA KEV" : null, m.euvd ? "ENISA EUVD" : null].filter(Boolean).join(" + ");
    annotate(
      failOnKev ? "error" : "warning",
      `TRIAGE REQUIRED: ${m.component.name}@${m.component.version} — ${m.cveId} is listed as actively exploited (${catalogs}). ` +
        `Verify reachability in your product; CRA Art. 14 clock starts on awareness of exploitation in your own product.`
    );
  }

  if (matches.length && failOnKev) {
    console.error(`Camber CRA Guard: ${matches.length} actively exploited match(es) and fail-on-kev is true.`);
    process.exit(1);
  }
}

main().catch((e) => {
  console.error(`Camber CRA Guard failed: ${e.stack || e.message}`);
  process.exit(1);
});
