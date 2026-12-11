"use strict";
// CycloneDX 1.5 SBOM builder. Zero dependencies.
const crypto = require("crypto");

const VERSION = "1.0.0";

function purl(c) {
  if (c.ecosystem === "npm") {
    const name = c.name.startsWith("@")
      ? "%40" + c.name.slice(1).split("/").map(encodeURIComponent).join("/")
      : encodeURIComponent(c.name);
    return `pkg:npm/${name}@${encodeURIComponent(c.version)}`;
  }
  if (c.ecosystem === "PyPI") {
    return `pkg:pypi/${c.name.toLowerCase()}@${encodeURIComponent(c.version)}`;
  }
  return `pkg:generic/${encodeURIComponent(c.name)}@${encodeURIComponent(c.version)}`;
}

function bomRef(c) {
  return purl(c);
}

function buildSbom(components, matches, { rootName = null } = {}) {
  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: "application",
            group: "OmniLertLab",
            name: "camber-cra-guard",
            version: VERSION,
            externalReferences: [{ type: "website", url: "https://camber.omnilert.tech" }],
          },
        ],
      },
      ...(rootName
        ? { component: { type: "application", name: rootName, "bom-ref": "root" } }
        : {}),
    },
    components: components.map((c) => ({
      type: "library",
      "bom-ref": bomRef(c),
      name: c.name,
      version: c.version,
      purl: purl(c),
      ...(c.license ? { licenses: [{ expression: c.license }] } : {}),
      properties: [
        { name: "camber:ecosystem", value: c.ecosystem },
        ...(c.dev ? [{ name: "camber:dev", value: "true" }] : []),
      ],
    })),
  };

  if (matches.length) {
    const byCve = new Map();
    for (const m of matches) {
      if (!byCve.has(m.cveId)) byCve.set(m.cveId, { ...m, affects: [] });
      byCve.get(m.cveId).affects.push({ ref: bomRef(m.component) });
    }
    sbom.vulnerabilities = [...byCve.values()].map((m) => ({
      "bom-ref": `vuln:${m.cveId}`,
      id: m.cveId,
      source: m.kev
        ? { name: "CISA KEV", url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" }
        : { name: "ENISA EUVD", url: "https://euvd.enisa.europa.eu" },
      references: [
        ...(m.osvId && m.osvId !== m.cveId
          ? [{ id: m.osvId, source: { name: "OSV", url: `https://osv.dev/vulnerability/${m.osvId}` } }]
          : []),
        ...(m.euvd && m.euvd.euvdId
          ? [{ id: m.euvd.euvdId, source: { name: "ENISA EUVD", url: "https://euvd.enisa.europa.eu" } }]
          : []),
      ],
      ...(m.summary ? { description: m.summary } : {}),
      analysis: { state: "exploitable" },
      affects: m.affects,
      properties: [
        ...(m.kev ? [{ name: "camber:cisa-kev", value: "true" }] : []),
        ...(m.euvd ? [{ name: "camber:enisa-euvd", value: m.euvd.euvdId || "true" }] : []),
        { name: "camber:triage", value: "required" },
      ],
    }));
  }
  return sbom;
}

module.exports = { buildSbom, purl, VERSION };
