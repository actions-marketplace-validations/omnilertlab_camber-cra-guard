"use strict";
// Feed access + exploited-vulnerability matching. Zero dependencies.
//
// Sources (all public, no API key):
//   CISA KEV  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//   ENISA EUVD https://euvdservices.enisa.europa.eu/api/kev/dump  (services host; the SPA host serves HTML)
//   OSV.dev   https://api.osv.dev/v1/querybatch + /v1/vulns/{id} (component -> CVE mapping)
//
// Test hooks: CAMBER_KEV_FILE / CAMBER_EUVD_FILE / CAMBER_OSV_FILE point at
// local JSON fixtures instead of the network (used by the test suite).

const fs = require("fs");

const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EUVD_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump";
const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";

async function fetchJson(url, { method = "GET", body = null, timeoutMs = 30000, retries = 2 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        method,
        headers: {
          accept: "application/json",
          "user-agent": "camber-cra-guard/1.0.0 (+https://camber.omnilert.tech)",
          ...(body ? { "content-type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
      return await res.json();
    } catch (e) {
      lastErr = e;
      if (attempt < retries) await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
    }
  }
  throw lastErr;
}

function readFixture(envName) {
  const path = process.env[envName];
  if (!path) return null;
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

// Returns Map<cveId, {cveId, vendorProject, product, vulnerabilityName, dateAdded, dueDate, ransomware}>
async function loadKev() {
  const data = readFixture("CAMBER_KEV_FILE") || (await fetchJson(KEV_URL));
  const map = new Map();
  for (const v of data.vulnerabilities || []) {
    if (!v.cveID) continue;
    map.set(v.cveID.toUpperCase(), {
      cveId: v.cveID.toUpperCase(),
      vendorProject: v.vendorProject || null,
      product: v.product || null,
      vulnerabilityName: v.vulnerabilityName || null,
      dateAdded: v.dateAdded || null,
      dueDate: v.dueDate || null,
      ransomware: v.knownRansomwareCampaignUse || null,
    });
  }
  return map;
}

// Returns Map<cveId, {cveId, euvdId, dateAdded, sources}>
async function loadEuvd() {
  const data = readFixture("CAMBER_EUVD_FILE") || (await fetchJson(EUVD_URL));
  const map = new Map();
  for (const v of Array.isArray(data) ? data : []) {
    if (!v.cveId) continue;
    map.set(v.cveId.toUpperCase(), {
      cveId: v.cveId.toUpperCase(),
      euvdId: v.euvdId || null,
      dateAdded: v.dateAdded || null,
      sources: v.sources || [],
    });
  }
  return map;
}

function componentKey(c) {
  return `${c.ecosystem}:${c.name}@${c.version}`;
}

// Map each component to its known vulnerabilities via OSV.dev.
// Returns Map<componentKey, [{id, aliases, summary}]>
async function loadOsvVulns(components) {
  const fixture = readFixture("CAMBER_OSV_FILE");
  const result = new Map();
  if (fixture) {
    for (const c of components) {
      result.set(componentKey(c), fixture[componentKey(c)] || []);
    }
    return result;
  }
  if (components.length === 0) return result;

  // querybatch: 1000 queries max per call.
  const idsByComponent = new Map();
  for (let i = 0; i < components.length; i += 1000) {
    const chunk = components.slice(i, i + 1000);
    const data = await fetchJson(OSV_BATCH_URL, {
      method: "POST",
      body: {
        queries: chunk.map((c) => ({
          package: { name: c.name, ecosystem: c.ecosystem },
          version: c.version,
        })),
      },
    });
    (data.results || []).forEach((r, j) => {
      idsByComponent.set(
        componentKey(chunk[j]),
        (r.vulns || []).map((v) => v.id)
      );
    });
  }

  // Resolve aliases (GHSA -> CVE) for the unique vuln IDs, bounded concurrency.
  const uniqueIds = [...new Set([...idsByComponent.values()].flat())];
  const details = new Map();
  let cursor = 0;
  async function worker() {
    while (cursor < uniqueIds.length) {
      const id = uniqueIds[cursor++];
      try {
        const v = await fetchJson(OSV_VULN_URL + encodeURIComponent(id), { retries: 1 });
        details.set(id, {
          id,
          aliases: (v.aliases || []).map((a) => String(a).toUpperCase()),
          summary: v.summary || null,
        });
      } catch {
        details.set(id, { id, aliases: [], summary: null });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(10, uniqueIds.length) }, worker));

  for (const c of components) {
    const ids = idsByComponent.get(componentKey(c)) || [];
    result.set(componentKey(c), ids.map((id) => details.get(id)).filter(Boolean));
  }
  return result;
}

// Intersect component vulnerabilities with the exploited sets.
// Returns [{ component, cveId, osvId, summary, kev|null, euvd|null }]
function matchExploited(components, osvVulns, kev, euvd) {
  const matches = [];
  for (const c of components) {
    const vulns = osvVulns.get(componentKey(c)) || [];
    const seenCve = new Set();
    for (const v of vulns) {
      const cves = [v.id, ...v.aliases].filter((x) => /^CVE-\d{4}-\d+$/i.test(x));
      for (const raw of cves) {
        const cveId = raw.toUpperCase();
        if (seenCve.has(cveId)) continue;
        const kevHit = kev.get(cveId) || null;
        const euvdHit = euvd.get(cveId) || null;
        if (!kevHit && !euvdHit) continue;
        seenCve.add(cveId);
        matches.push({ component: c, cveId, osvId: v.id, summary: v.summary, kev: kevHit, euvd: euvdHit });
      }
    }
  }
  return matches.sort((a, b) =>
    `${a.component.name}@${a.component.version}:${a.cveId}`.localeCompare(
      `${b.component.name}@${b.component.version}:${b.cveId}`
    )
  );
}

module.exports = { loadKev, loadEuvd, loadOsvVulns, matchExploited, componentKey, KEV_URL, EUVD_URL };
