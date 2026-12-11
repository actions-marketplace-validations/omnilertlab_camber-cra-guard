"use strict";
// Lockfile parsers — zero dependencies. Each returns
// [{ ecosystem: "npm"|"PyPI", name, version, license|null, dev: bool }].

function cleanLicense(v) {
  if (!v) return null;
  if (typeof v === "string") return v;
  if (Array.isArray(v)) {
    const parts = v.map(cleanLicense).filter(Boolean);
    return parts.length ? parts.join(" OR ") : null;
  }
  if (typeof v === "object" && v.type) return String(v.type);
  return null;
}

// package-lock.json v2/v3 ("packages") and v1 ("dependencies" tree).
function parsePackageLock(text) {
  const data = JSON.parse(text);
  const out = [];
  if (data.packages && typeof data.packages === "object") {
    for (const [path, meta] of Object.entries(data.packages)) {
      if (!path || !meta || !meta.version) continue; // root entry
      const idx = path.lastIndexOf("node_modules/");
      if (idx === -1) continue;
      const name = meta.name || path.slice(idx + "node_modules/".length);
      if (!name) continue;
      out.push({
        ecosystem: "npm",
        name,
        version: String(meta.version),
        license: cleanLicense(meta.license),
        dev: Boolean(meta.dev),
      });
    }
  }
  if (out.length === 0 && data.dependencies && typeof data.dependencies === "object") {
    const walk = (deps) => {
      for (const [name, meta] of Object.entries(deps)) {
        if (!meta || !meta.version) continue;
        out.push({
          ecosystem: "npm",
          name,
          version: String(meta.version),
          license: cleanLicense(meta.license),
          dev: Boolean(meta.dev),
        });
        if (meta.dependencies) walk(meta.dependencies);
      }
    };
    walk(data.dependencies);
  }
  return out;
}

// yarn.lock v1 (classic) and v2+ (berry).
function parseYarnLock(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let currentNames = [];
  let version = null;
  const flush = () => {
    if (version && currentNames.length) {
      for (const name of currentNames) {
        out.push({ ecosystem: "npm", name, version, license: null, dev: false });
      }
    }
    currentNames = [];
    version = null;
  };
  for (const line of lines) {
    if (!line.trim() || line.startsWith("#")) continue;
    if (!/^\s/.test(line) && line.trimEnd().endsWith(":")) {
      flush();
      // Header: name@range, "name@range", "@scope/name@range", berry "name@npm:range"
      const header = line.trim().slice(0, -1);
      const names = new Set();
      for (const part of header.split(/,\s*/)) {
        const p = part.replace(/^"|"$/g, "");
        const m = p.match(/^(@[^/]+\/[^@]+|[^@]+)@/);
        if (m) names.add(m[1]);
      }
      currentNames = [...names];
    } else {
      const vm = line.match(/^\s+version[:\s]+"?([^"\s]+)"?\s*$/);
      if (vm) version = vm[1];
      const rm = line.match(/^\s+resolution:\s+"(@[^/]+\/[^@]+|[^@]+)@npm:([^"]+)"\s*$/);
      if (rm) {
        currentNames = [rm[1]];
        version = rm[2];
      }
    }
  }
  flush();
  return out;
}

// pnpm-lock.yaml v6 ("packages: /name@version:") and v9 ("snapshots: name@version:").
function parsePnpmLock(text) {
  const out = [];
  let section = null;
  for (const line of text.split(/\r?\n/)) {
    const sec = line.match(/^([A-Za-z]+):\s*$/);
    if (sec) {
      section = sec[1];
      continue;
    }
    if (section !== "packages" && section !== "snapshots") continue;
    const m = line.match(/^ {2}'?\/?(@[^/\s']+\/[^@\s']+|[^@\s'/]+)@([0-9][^:\s'()]*)(?:\([^)]*\))?'?:(?:\s.*)?$/);
    if (m) {
      out.push({ ecosystem: "npm", name: m[1], version: m[2], license: null, dev: false });
    }
  }
  return out;
}

// requirements.txt — pinned (==) entries only; unpinned are counted, not guessed.
function parseRequirements(text) {
  const out = [];
  let unpinned = 0;
  for (let line of text.split(/\r?\n/)) {
    line = line.split("#")[0].split(";")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const m = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([^\s,]+)/);
    if (m) {
      out.push({
        ecosystem: "PyPI",
        name: m[1].toLowerCase().replace(/[-_.]+/g, "-"),
        version: m[2],
        license: null,
        dev: false,
      });
    } else if (/^[A-Za-z0-9._-]+/.test(line)) {
      unpinned += 1;
    }
  }
  out.unpinned = unpinned;
  return out;
}

const PARSERS = {
  "package-lock.json": parsePackageLock,
  "yarn.lock": parseYarnLock,
  "pnpm-lock.yaml": parsePnpmLock,
  "requirements.txt": parseRequirements,
};

function dedupe(components) {
  const seen = new Map();
  for (const c of components) {
    const key = `${c.ecosystem}:${c.name}@${c.version}`;
    const prev = seen.get(key);
    if (!prev) seen.set(key, c);
    else {
      if (!prev.license && c.license) prev.license = c.license;
      prev.dev = prev.dev && c.dev; // prod anywhere wins
    }
  }
  return [...seen.values()].sort((a, b) =>
    `${a.ecosystem}:${a.name}@${a.version}`.localeCompare(`${b.ecosystem}:${b.name}@${b.version}`)
  );
}

module.exports = { parsePackageLock, parseYarnLock, parsePnpmLock, parseRequirements, PARSERS, dedupe };
