const API = 'https://api.osv.dev/v1';

const clean = (v) => String(v || '').trim().replace(/^[\^~=v>\s]+/, '').split(/\s|\|\||,/)[0];
const isVer = (v) => /^\d+(\.\d+)*([-.+][0-9A-Za-z.-]+)?$/.test(v);

export function parsePackageJson(text) {
  const j = typeof text === 'string' ? JSON.parse(text) : text;
  const out = [];
  for (const k of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries(j[k] || {})) {
      const v = clean(spec);
      if (isVer(v)) out.push({ name, version: v, ecosystem: 'npm', source: 'package.json' });
    }
  }
  return out;
}

export function parsePackageLock(text) {
  const j = typeof text === 'string' ? JSON.parse(text) : text;
  const out = [];
  if (j.packages) {
    for (const [p, d] of Object.entries(j.packages)) {
      if (!p || !d || !d.version) continue;
      const name = d.name || p.slice(p.lastIndexOf('node_modules/') + 13);
      if (isVer(d.version)) out.push({ name, version: d.version, ecosystem: 'npm', source: 'package-lock.json' });
    }
  } else if (j.dependencies) {
    const walk = (deps) => {
      for (const [name, d] of Object.entries(deps)) {
        if (d && d.version && isVer(d.version)) out.push({ name, version: d.version, ecosystem: 'npm', source: 'package-lock.json' });
        if (d && d.dependencies) walk(d.dependencies);
      }
    };
    walk(j.dependencies);
  }
  return out;
}

export function parseRequirements(text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.split('#')[0].trim();
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;]+)/);
    if (m) out.push({ name: m[1], version: m[3], ecosystem: 'PyPI', source: 'requirements.txt' });
  }
  return out;
}

export function collect(input) {
  const list = [];
  for (const p of input.packages || []) {
    if (p && p.name && p.version) list.push({ name: String(p.name), version: clean(p.version), ecosystem: p.ecosystem || 'npm', source: 'packages' });
  }
  if (input.packageJson) list.push(...parsePackageJson(input.packageJson));
  if (input.packageLock) list.push(...parsePackageLock(input.packageLock));
  if (input.requirementsTxt) list.push(...parseRequirements(input.requirementsTxt));
  const seen = new Set();
  return list.filter((p) => {
    const k = p.ecosystem + '|' + p.name + '|' + p.version;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export function cmp(a, b) {
  const pa = String(a).split(/[.+-]/), pb = String(b).split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '0', y = pb[i] ?? '0';
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) { const d = Number(x) - Number(y); if (d) return Math.sign(d); }
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function fixedFor(vuln, pkg) {
  const fixed = [];
  for (const a of vuln.affected || []) {
    if (!a.package || a.package.name.toLowerCase() !== pkg.name.toLowerCase() || a.package.ecosystem !== pkg.ecosystem) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixed.push(e.fixed);
  }
  return [...new Set(fixed)].sort(cmp);
}

function severity(v) {
  const d = v.database_specific || {};
  if (d.severity) return String(d.severity).toUpperCase();
  const s = (v.severity || [])[0];
  return s ? s.type + ' ' + s.score : 'UNKNOWN';
}

async function post(fetchFn, url, body) {
  for (let i = 0; i < 4; i++) {
    const r = await fetchFn(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (r.ok) return r.json();
    if (r.status < 500 && r.status !== 429) throw new Error('OSV ' + r.status);
    await new Promise((s) => setTimeout(s, 1000 * 2 ** i));
  }
  throw new Error('OSV unavailable');
}

async function get(fetchFn, url) {
  for (let i = 0; i < 4; i++) {
    const r = await fetchFn(url);
    if (r.ok) return r.json();
    if (r.status < 500 && r.status !== 429) throw new Error('OSV ' + r.status);
    await new Promise((s) => setTimeout(s, 1000 * 2 ** i));
  }
  throw new Error('OSV unavailable');
}

export async function audit(pkgs, { fetchFn = fetch, concurrency = 8, minSeverity = '' } = {}) {
  const hits = pkgs.map(() => []);
  for (let i = 0; i < pkgs.length; i += 500) {
    const chunk = pkgs.slice(i, i + 500);
    const res = await post(fetchFn, API + '/querybatch', { queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) });
    for (let j = 0; j < chunk.length; j++) {
      let r = res.results[j] || {};
      hits[i + j].push(...(r.vulns || []).map((v) => v.id));
      while (r.next_page_token) {
        r = await post(fetchFn, API + '/query', { package: { name: chunk[j].name, ecosystem: chunk[j].ecosystem }, version: chunk[j].version, page_token: r.next_page_token });
        hits[i + j].push(...(r.vulns || []).map((v) => v.id));
      }
    }
  }
  const ids = [...new Set(hits.flat())];
  const det = new Map();
  let k = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, ids.length) }, async () => {
    while (k < ids.length) { const id = ids[k++]; det.set(id, await get(fetchFn, API + '/vulns/' + encodeURIComponent(id))); }
  }));
  const rank = { LOW: 1, MODERATE: 2, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const floor = rank[String(minSeverity).toUpperCase()] || 0;
  const rows = [], summary = [];
  pkgs.forEach((p, i) => {
    let safe = null;
    const vulns = [];
    for (const id of new Set(hits[i])) {
      const v = det.get(id);
      const sev = severity(v);
      if (floor && (rank[sev] || 0) < floor) continue;
      const fixed = fixedFor(v, p);
      const next = fixed.find((f) => cmp(f, p.version) > 0) || null;
      if (next && (!safe || cmp(next, safe) > 0)) safe = next;
      vulns.push(id);
      rows.push({
        ecosystem: p.ecosystem, package: p.name, version: p.version, source: p.source,
        vulnId: v.id, aliases: (v.aliases || []).join(', '), severity: sev,
        summary: v.summary || (v.details || '').slice(0, 200), fixedIn: next, allFixedVersions: fixed.join(', '),
        published: v.published, url: 'https://osv.dev/vulnerability/' + v.id,
      });
    }
    summary.push({ ecosystem: p.ecosystem, package: p.name, version: p.version, vulnerabilities: vulns.length, upgradeTo: vulns.length ? safe : null });
  });
  return { rows, summary };
}
