"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const FIX = path.join(__dirname, "fixtures");
const read = (f) => fs.readFileSync(path.join(FIX, f), "utf8");

const { parsePackageLock, parseYarnLock, parsePnpmLock, parseRequirements, dedupe } = require("../lib/parsers");
const { matchExploited } = require("../lib/feeds");
const { buildSbom, purl } = require("../lib/sbom");

test("package-lock v3: names, versions, licenses, scoped, nested, dev", () => {
  const cs = parsePackageLock(read("package-lock.json"));
  assert.equal(cs.length, 4);
  const byName = Object.fromEntries(cs.map((c) => [c.name, c]));
  assert.equal(byName["systeminformation"].version, "4.30.0");
  assert.equal(byName["systeminformation"].license, "MIT");
  assert.equal(byName["@scope/widget"].dev, true);
  assert.equal(byName["nested-dep"].version, "0.1.0");
});

test("yarn.lock v1", () => {
  const cs = parseYarnLock(read("yarn.lock"));
  assert.deepEqual(cs.map((c) => `${c.name}@${c.version}`).sort(), ["@scope/widget@2.0.0", "lodash@4.17.21"]);
});

test("pnpm-lock.yaml v9 snapshots", () => {
  const cs = parsePnpmLock(read("pnpm-lock.yaml"));
  assert.deepEqual(cs.map((c) => `${c.name}@${c.version}`).sort(), ["@scope/widget@2.0.0", "lodash@4.17.21"]);
});

test("requirements.txt: pinned only, extras/markers handled, unpinned counted", () => {
  const cs = parseRequirements(read("requirements.txt"));
  assert.deepEqual(cs.map((c) => `${c.name}@${c.version}`).sort(), ["django@5.1.4", "requests@2.32.3"]);
  assert.equal(cs.unpinned, 1);
  assert.equal(cs[0].ecosystem, "PyPI");
});

test("dedupe merges and prod wins over dev", () => {
  const cs = dedupe([
    { ecosystem: "npm", name: "a", version: "1.0.0", license: null, dev: true },
    { ecosystem: "npm", name: "a", version: "1.0.0", license: "MIT", dev: false },
  ]);
  assert.equal(cs.length, 1);
  assert.equal(cs[0].dev, false);
  assert.equal(cs[0].license, "MIT");
});

test("purl encoding (scoped npm, pypi)", () => {
  assert.equal(purl({ ecosystem: "npm", name: "@scope/widget", version: "2.0.0" }), "pkg:npm/%40scope/widget@2.0.0");
  assert.equal(purl({ ecosystem: "PyPI", name: "Django", version: "5.1.4" }), "pkg:pypi/django@5.1.4");
});

test("matchExploited: KEV+EUVD hit, clean component ignored", () => {
  const components = parsePackageLock(read("package-lock.json"));
  const osv = new Map(Object.entries(JSON.parse(read("osv.json"))));
  const kev = new Map([["CVE-2021-21315", { cveId: "CVE-2021-21315", dateAdded: "2022-01-18" }]]);
  const euvd = new Map([["CVE-2021-21315", { cveId: "CVE-2021-21315", euvdId: "EUVD-2021-0527" }]]);
  const matches = matchExploited(components, osv, kev, euvd);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].component.name, "systeminformation");
  assert.equal(matches[0].cveId, "CVE-2021-21315");
  assert.ok(matches[0].kev && matches[0].euvd);
});

test("SBOM is CycloneDX 1.5 shaped with vulnerabilities + affects", () => {
  const components = dedupe(parsePackageLock(read("package-lock.json")));
  const osv = new Map(Object.entries(JSON.parse(read("osv.json"))));
  const kev = new Map([["CVE-2021-21315", { cveId: "CVE-2021-21315" }]]);
  const euvd = new Map([["CVE-2021-21315", { cveId: "CVE-2021-21315", euvdId: "EUVD-2021-0527" }]]);
  const matches = matchExploited(components, osv, kev, euvd);
  const sbom = buildSbom(components, matches, { rootName: "fixture-app" });
  assert.equal(sbom.bomFormat, "CycloneDX");
  assert.equal(sbom.specVersion, "1.5");
  assert.match(sbom.serialNumber, /^urn:uuid:/);
  assert.equal(sbom.components.length, 4);
  for (const c of sbom.components) {
    assert.equal(c.type, "library");
    assert.ok(c["bom-ref"] && c.purl && c.name && c.version);
  }
  assert.equal(sbom.vulnerabilities.length, 1);
  assert.equal(sbom.vulnerabilities[0].id, "CVE-2021-21315");
  assert.equal(sbom.vulnerabilities[0].affects[0].ref, "pkg:npm/systeminformation@4.30.0");
});

test("end-to-end CLI with fixture feeds: SBOM written, match reported, exit 0 warn / 1 fail-on-kev", () => {
  const tmp = fs.mkdtempSync(path.join(require("os").tmpdir(), "camber-test-"));
  const sbomPath = path.join(tmp, "sbom.json");
  const env = {
    ...process.env,
    CAMBER_KEV_FILE: path.join(FIX, "kev.json"),
    CAMBER_EUVD_FILE: path.join(FIX, "euvd.json"),
    CAMBER_OSV_FILE: path.join(FIX, "osv.json"),
  };
  const out = execFileSync(
    process.execPath,
    [path.join(__dirname, "..", "index.js"), "--working-directory", FIX, "--lockfiles", "package-lock.json", "--sbom-path", sbomPath],
    { env, encoding: "utf8" }
  );
  assert.match(out, /TRIAGE REQUIRED/);
  assert.match(out, /CVE-2021-21315/);
  const sbom = JSON.parse(fs.readFileSync(sbomPath, "utf8"));
  assert.equal(sbom.specVersion, "1.5");
  assert.equal(sbom.components.length, 4);

  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        [path.join(__dirname, "..", "index.js"), "--working-directory", FIX, "--lockfiles", "package-lock.json", "--sbom-path", sbomPath, "--fail-on-kev"],
        { env, encoding: "utf8" }
      ),
    (e) => e.status === 1
  );
});
