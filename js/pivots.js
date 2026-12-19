// CLOCKEDF12 pivot engine.
// Real public-source follow-up lookups: RDAP, DNS over HTTPS (dns.google),
// certificate transparency (crt.sh), and the Wayback Machine CDX index.
// Bounded: hard caps on requests, depth, and results. No fabricated data.

import { convertTimestamp, ipv6ToPtr } from './extract.js';

const MAX_PIVOT_REQUESTS = 24;   // per investigation session
const MAX_DEPTH = 2;             // pivot chain depth
const PER_SOURCE_CAP = 6;        // results kept per lookup
const cache = new Map();
let requestCount = 0;
let exhausted = false;

export function resetPivotBudget() {
  requestCount = 0;
  exhausted = false;
  cache.clear();
}

export function pivotBudgetExhausted() { return exhausted; }

async function boundedFetch(url, opts = {}, timeoutMs = 9000) {
  if (requestCount >= MAX_PIVOT_REQUESTS) {
    exhausted = true;
    const err = new Error('Pivot request budget exhausted for this investigation (cap: ' + MAX_PIVOT_REQUESTS + ').');
    err.name = 'PivotLimitError';
    throw err;
  }
  if (cache.has(url)) return cache.get(url);
  requestCount++;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: ctrl.signal, credentials: 'omit' });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    const text = await res.text();
    cache.set(url, text);
    return text;
  } finally {
    clearTimeout(timer);
  }
}

function fail(kind, detail) {
  return { kind: 'lookup-failed', outcome: 'failed', label: kind, error: detail, requiresManualReview: true };
}

function limitHit(kind, detail) {
  return { kind: 'limit-reached', outcome: 'limit-reached', label: kind, error: detail, requiresManualReview: true,
    note: 'The investigation limit was reached before this lookup could run. Raise it by running a fresh scan.' };
}

function noFindings(kind, label, detail, source) {
  return { kind, outcome: 'no-findings', label, note: detail, source,
    requiresManualReview: false };
}

function isLimit(e) { return e && e.name === 'PivotLimitError'; }

// ---- IP pivot: RDAP + reverse DNS ---------------------------------------
export async function pivotIp(ip) {
  const out = [];
  try {
    const raw = await boundedFetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
    const j = JSON.parse(raw);
    const entities = (j.entities || []).slice(0, PER_SOURCE_CAP).map(e => ({
      handle: e.handle,
      roles: e.roles,
      name: e.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || null
    }));
    const meaningful = j.name || j.handle || entities.length;
    if (meaningful) {
      out.push({
        kind: 'rdap-ip', outcome: 'findings', label: 'Network registration (RDAP)',
        searched: `the public registration record for ${ip}`,
        ip, name: j.name || null, handle: j.handle || null,
        type: j.type || null, country: j.country || null,
        parentHandle: j.parentHandle || null, entities,
        source: `https://rdap.org/ip/${ip}`
      });
    } else {
      const nf = noFindings('rdap-ip', 'Network registration (RDAP)',
        'The registry answered, but the record carries no network name, handle, or responsible entity.',
        `https://rdap.org/ip/${ip}`);
      nf.searched = `the public registration record for ${ip}`;
      out.push(nf);
    }
  } catch (e) { out.push(isLimit(e) ? limitHit('RDAP (IP)', e.message) : fail('RDAP (IP)', e.message)); }

  let ptr = null;
  if (ip.includes(':')) {
    ptr = ipv6ToPtr(ip);
    if (!ptr) {
      out.push({ kind: 'unsupported', outcome: 'unsupported', label: 'Reverse DNS (IPv6)',
        note: `The address "${ip}" could not be expanded to a reverse-DNS name, so this lookup is not supported for it.`,
        source: 'extension analysis' });
    }
  } else {
    ptr = ip.split('.').reverse().join('.') + '.in-addr.arpa';
  }
  if (ptr) {
    try {
      const raw = await boundedFetch(`https://dns.google/resolve?name=${ptr}&type=PTR`);
      const j = JSON.parse(raw);
      const names = (j.Answer || []).slice(0, PER_SOURCE_CAP).map(a => a.data);
      if (names.length) {
        out.push({ kind: 'dns', outcome: 'findings', label: 'Reverse DNS', ip, ptrNames: names, searched: `the reverse-DNS name for ${ip}`, source: `https://dns.google/resolve?name=${ptr}&type=PTR` });
      } else {
        const nf2 = noFindings('dns', 'Reverse DNS', 'The DNS lookup succeeded but no PTR record exists for this address.', `https://dns.google/resolve?name=${ptr}&type=PTR`);
        nf2.searched = `the reverse-DNS name for ${ip}`;
        out.push(nf2);
      }
    } catch (e) { out.push(isLimit(e) ? limitHit('Reverse DNS', e.message) : fail('Reverse DNS', e.message)); }
  }
  return out;
}

// ---- Domain pivot: RDAP + DNS + cert transparency + Wayback --------------
export async function pivotDomain(domain) {
  const out = [];
  try {
    const raw = await boundedFetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
    const j = JSON.parse(raw);
    const events = (j.events || []).map(e => ({ action: e.eventAction, date: e.eventDate }));
    const ns = (j.nameservers || []).slice(0, PER_SOURCE_CAP).map(n => n.ldhName).filter(Boolean);
    const registrar = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
    const meaningful = j.handle || events.length || ns.length;
    if (meaningful) {
      out.push({
        kind: 'rdap-domain', outcome: 'findings', label: 'Domain registration (RDAP)',
        domain, handle: j.handle || null, status: j.status || [], events, nameservers: ns,
        registrar: registrar?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || null,
        source: `https://rdap.org/domain/${domain}`
      });
    } else {
      out.push(noFindings('rdap-domain', 'Domain registration (RDAP)',
        'The registry answered, but returned no handle, events, or nameservers for this domain.',
        `https://rdap.org/domain/${domain}`));
    }
  } catch (e) { out.push(isLimit(e) ? limitHit('RDAP (domain)', e.message) : fail('RDAP (domain)', e.message)); }

  try {
    const raw = await boundedFetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`);
    const j = JSON.parse(raw);
    const addrs = (j.Answer || []).filter(a => a.type === 1).slice(0, PER_SOURCE_CAP).map(a => a.data);
    if (addrs.length) {
      out.push({ kind: 'dns', outcome: 'findings', label: 'DNS A records', domain, addresses: addrs, source: `https://dns.google/resolve?name=${domain}&type=A` });
    } else {
      out.push(noFindings('dns', 'DNS A records', 'The DNS lookup succeeded but the domain has no A records.', `https://dns.google/resolve?name=${domain}&type=A`));
    }
  } catch (e) { out.push(isLimit(e) ? limitHit('DNS', e.message) : fail('DNS', e.message)); }

  try {
    const raw = await boundedFetch(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`);
    const j = JSON.parse(raw);
    const names = new Set();
    const issuers = new Set();
    let earliest = null, latest = null;
    for (const row of j.slice(0, 200)) {
      String(row.name_value || '').split('\n').forEach(n => names.add(n.trim().toLowerCase()));
      if (row.issuer_name) issuers.add(row.issuer_name.slice(0, 80));
      if (row.not_before && (!earliest || row.not_before < earliest)) earliest = row.not_before;
      if (row.not_after && (!latest || row.not_after > latest)) latest = row.not_after;
    }
    if (names.size) {
      out.push({
        kind: 'cert-transparency', outcome: 'findings', label: 'Certificate transparency',
        domain, names: [...names].slice(0, PER_SOURCE_CAP * 2), issuers: [...issuers].slice(0, PER_SOURCE_CAP),
        earliest, latest, totalRecords: j.length,
        source: `https://crt.sh/?q=${domain}`
      });
    } else {
      out.push(noFindings('cert-transparency', 'Certificate transparency',
        'The certificate transparency log answered but holds no certificates for this domain.',
        `https://crt.sh/?q=${domain}`));
    }
  } catch (e) { out.push(isLimit(e) ? limitHit('Certificate transparency', e.message) : fail('Certificate transparency', e.message)); }

  try {
    const raw = await boundedFetch(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&limit=5&from=1996&collapse=timestamp:6`);
    const j = JSON.parse(raw);
    if (Array.isArray(j) && j.length > 1) {
      out.push({
        kind: 'archive', outcome: 'findings', label: 'Web archive captures (Wayback)',
        domain, captures: j.slice(1).map(r => ({ timestamp: r[1], original: r[2], status: r[4] })),
        source: `https://web.archive.org/cdx/search/cdx?url=${domain}`
      });
    } else {
      out.push(noFindings('archive', 'Web archive captures (Wayback)',
        'The Wayback Machine answered but holds no captures of this domain.',
        `https://web.archive.org/cdx/search/cdx?url=${domain}`));
    }
  } catch (e) { out.push(isLimit(e) ? limitHit('Wayback CDX', e.message) : fail('Wayback CDX', e.message)); }
  return out;
}

// ---- Email pivot: domain investigation + role context ---------------------
export async function pivotEmail(email, context) {
  const domain = String(email).split('@')[1];
  const out = [];
  if (domain) {
    const domResults = await pivotDomain(domain);
    out.push(...domResults.map(r => ({ ...r, viaEmail: email })));
  }
  out.push({
    kind: 'email-context', outcome: 'analysis', label: 'Address role assessment',
    email, contextAssessment: context || 'No surrounding context recorded.',
    source: 'extension analysis'
  });
  return out;
}

// ---- Username pivot: cross-record corroboration inside captured data -----
// No public API is used for username searches; instead the extension checks
// whether the same username appears in other captured records, and checks
// the public archive for the page it was found on.
export async function pivotUsername(username, occurrences, pageUrl) {
  const out = [];
  out.push({
    kind: 'cross-record', outcome: 'analysis', label: 'Cross-record occurrences',
    username,
    occurrences: occurrences.map(o => ({ url: o.source?.url || '', fieldPath: o.source?.fieldPath || '', capturedAt: o.capturedAt })).slice(0, PER_SOURCE_CAP * 2),
    note: occurrences.length > 1
      ? `The username appears in ${occurrences.length} captured records. Distinct sources strengthen the case that the records describe the same account.`
      : 'The username appears once in captured data. No internal corroboration is available.',
    source: 'extension captured data'
  });
  if (pageUrl) {
    try {
      const raw = await boundedFetch(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(pageUrl)}&output=json&limit=5&collapse=timestamp:6`);
      const j = JSON.parse(raw);
      if (Array.isArray(j) && j.length > 1) {
        out.push({
          kind: 'archive', outcome: 'findings', label: 'Archive history for the page where it appeared',
          url: pageUrl, captures: j.slice(1).map(r => ({ timestamp: r[1], original: r[2], status: r[4] })),
          source: `https://web.archive.org/cdx/search/cdx?url=${pageUrl}`
        });
      } else {
        out.push(noFindings('archive', 'Archive history for the page where it appeared',
          'The Wayback Machine answered but holds no captures of this page.',
          `https://web.archive.org/cdx/search/cdx?url=${pageUrl}`));
      }
    } catch (e) { out.push(isLimit(e) ? limitHit('Wayback CDX', e.message) : fail('Wayback CDX', e.message)); }
  }
  return out;
}

// Account identifiers: compare the same identifier across captured records
// and state plainly whether a relationship can be established.
export function pivotAccountId(id, occurrences) {
  const distinct = new Set(occurrences.map(o => o.source?.url).filter(Boolean));
  return [{
    kind: 'cross-record', outcome: 'analysis', label: 'Cross-record identifier comparison',
    id,
    occurrences: occurrences.map(o => ({ url: o.source?.url || '', fieldPath: o.source?.fieldPath || '', capturedAt: o.capturedAt })).slice(0, PER_SOURCE_CAP * 2),
    note: occurrences.length > 1
      ? `The identifier appears in ${occurrences.length} captured records across ${distinct.size} source(s). Shared identifiers establish that records share a value; whether they describe the same person requires the surrounding fields.`
      : 'The identifier appears once in captured data. No internal corroboration is available.',
    source: 'extension captured data'
  }];
}

// ---- Timestamp pivot: pure conversion, no network --------------------------
export function pivotTimestamp(raw, unit, fieldPath) {
  const c = convertTimestamp(raw, unit);
  if (!c) return [fail('Timestamp conversion', 'Value could not be converted.')];
  return [{
    kind: 'timestamp', outcome: 'analysis', label: 'Timestamp conversion',
    unix: c.unix, utc: c.utc, eastern: c.eastern,
    fieldPath: fieldPath || null,
    note: `Converted with daylight-saving-aware US Eastern formatting. The field "${fieldPath || 'unknown'}" hints at the event, but the exact event cannot be confirmed from the value alone.`,
    source: 'extension analysis'
  }];
}

// Dispatcher with chain-depth enforcement.
export async function runPivot(finding, allFindings, depth = 0) {
  if (depth > MAX_DEPTH) {
    return [{ kind: 'depth-limit', label: 'Pivot depth limit', note: `Chain stopped at depth ${MAX_DEPTH}. Follow the lead manually if warranted.`, source: 'extension policy' }];
  }
  const v = String(finding.value ?? '');
  switch (finding.type) {
    case 'ipv4':
    case 'ipv6': return pivotIp(v);
    case 'email': return pivotEmail(v, finding.context);
    case 'timestamp': {
      const out = pivotTimestamp(finding.rawValue ?? v, finding.tsUnit || 's', finding.source?.fieldPath);
      // Correlate with other documented events from the same source when any
      // exist: co-occurring timestamps can sequence a record's history.
      const siblings = allFindings.filter(o =>
        o.type === 'timestamp' && o.id !== finding.id && o.converted &&
        o.source?.url && o.source.url === finding.source?.url).slice(0, 6);
      if (siblings.length && out[0]?.kind === 'timestamp') {
        out[0].correlated = siblings.map(o => ({ utc: o.converted.utc, fieldPath: o.source?.fieldPath || null }));
        out[0].note += ` ${siblings.length} other timestamp(s) from the same source were converted for comparison: ` +
          siblings.map(o => `${o.converted.utc}${o.source?.fieldPath ? ' (' + o.source.fieldPath + ')' : ''}`).join('; ') +
          '. Proximity in time suggests related events; it does not prove one caused the other.';
      }
      return out;
    }
    case 'username-candidate': {
      const occurrences = allFindings.filter(f => String(f.value).toLowerCase() === v.toLowerCase());
      return pivotUsername(v, occurrences, finding.source?.url);
    }
    case 'account-id': {
      const occurrences = allFindings.filter(f => String(f.value) === v || String(f.value).endsWith(`: ${v}`));
      return pivotAccountId(v, occurrences);
    }
    case 'domain-ref': return pivotDomain(v);
    default: {
      const host = (() => { try { return new URL(v).hostname; } catch { return ''; } })();
      if (finding.type === 'url' && host) return pivotDomain(host);
      return [{ kind: 'unsupported', outcome: 'unsupported', label: 'No supported pivot',
        note: `Findings of type "${finding.type}" have no supported automated follow-up. Manual research is required.`,
        source: 'extension policy' }];
    }
  }
}

// ---- FIX P: query descriptions and relationship assessment (pure) ---------

// Coarse registrable-domain estimate. Not a full public-suffix list; the
// common two-level suffixes below keep it honest for the usual cases.
export function registrableDomain(host) {
  const parts = String(host || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const MULTI = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'com.br', 'co.jp', 'or.jp', 'co.kr', 'com.cn', 'net.cn', 'com.mx', 'co.in', 'com.sg', 'com.tr']);
  const tail2 = parts.slice(-2).join('.');
  if (MULTI.has(tail2) && parts.length >= 3) return parts.slice(-3).join('.');
  return tail2;
}

// When a lookup did not record what it searched, describe it from the
// lookup kind and the triggering value so the trace is never blank.
export function defaultSearched(r, f) {
  const v = String(f.value ?? '');
  const host = (() => { try { return new URL(v).hostname; } catch { return ''; } })();
  switch (r.kind) {
    case 'rdap-ip': return `the public registration record for ${r.ip || v}`;
    case 'rdap-domain': return `the public registration record for ${r.domain || host || v}`;
    case 'dns': return r.ptrNames !== undefined || r.label === 'Reverse DNS'
      ? `the reverse-DNS name for ${r.ip || v}`
      : `A records for ${r.domain || host || v}`;
    case 'cert-transparency': return `the public certificate transparency log for ${r.domain || host || v}`;
    case 'archive': return `the Wayback Machine capture index for ${r.domain || r.url || host || v}`;
    case 'email-context': return `the surrounding captured context of ${r.email || v}`;
    case 'cross-record': return `captured records for exact occurrences of ${r.username || r.id || v}`;
    case 'timestamp': return `the raw value ${v} (local conversion, no outside service)`;
    case 'lookup-failed': return `the ${r.label} lookup for ${v}`;
    case 'limit-reached': return `the ${r.label} lookup for ${v}`;
    case 'depth-limit': return 'a chained lookup beyond the enforced depth limit';
    case 'unsupported': return `an automated follow-up for "${v}"`;
    default: return `the ${r.label || r.kind} lookup for ${v}`;
  }
}

// Assess what the follow-up evidence actually establishes about the
// relationship between a finding and the scanned page or entered targets.
// Pure function: ctx = { siteUrl, targets, observedIps:Set,
// observedIpCounts:Map, observedRegs:Set }. Four classes:
//   confirmed  - direct target match, observed answering captured traffic,
//                or same registrable domain as the scanned page / a domain
//                target. A textual match confirms presence, not identity;
//                the basis always says which.
//   possible   - corroborating evidence that does not by itself prove a
//                link (same value across distinct records, names under the
//                same registrable domain, shared email domain with a target).
//   none       - lookups answered but nothing ties the value to the page or
//                targets. Shared hosting alone never upgrades this.
//   incomplete - sources failed or never answered; nothing is established.
export function assessRelationship(f, ctx) {
  const results = f.pivots || [];
  const failed = results.filter(r => r.outcome === 'failed' || r.outcome === 'limit-reached');
  const answered = results.filter(r => r.outcome !== 'failed' && r.outcome !== 'limit-reached');
  if (!results.length || !answered.length) {
    return {
      connection: 'incomplete',
      basis: failed.length
        ? `Every attempted lookup failed: ${failed.map(r => `${r.label} (${r.error || 'no detail'})`).join('; ')}.`
        : 'No follow-up lookup produced an answer.',
      uncertainty: 'Everything about this lead remains unverified. A fresh scan can retry the failed lookups.',
      siteRelationship: 'unknown'
    };
  }

  const value = String(f.value ?? '');
  const lower = value.toLowerCase();
  const isIp = f.type === 'ipv4' || f.type === 'ipv6';
  const siteHost = (() => { try { return new URL(ctx.siteUrl || '').hostname.toLowerCase(); } catch { return ''; } })();
  const siteReg = registrableDomain(siteHost);
  const valueHost = (() => {
    if (lower.includes('@')) return lower.split('@')[1];
    try { return new URL(value).hostname.toLowerCase(); } catch { return lower; }
  })();
  const valueReg = registrableDomain(valueHost);
  const targets = ctx.targets || [];
  const targetExact = targets.find(t => t.norm === lower);
  const targetRegs = new Set(targets
    .map(t => t.type === 'email' ? registrableDomain(t.norm.split('@')[1]) : registrableDomain(t.norm))
    .filter(x => x && x.includes('.')));
  const observedIps = ctx.observedIps || new Set();
  const observedIpCounts = ctx.observedIpCounts || new Map();

  // Confirmed: exact target match.
  if (targetExact) {
    return {
      connection: 'confirmed',
      basis: `The value matches the investigation target "${targetExact.raw}" exactly, so the follow-up evidence below describes that target directly. The textual match confirms the string appears here; the lookups establish what is publicly recorded about it.`,
      uncertainty: 'Whether the surrounding record actually belongs to the target still depends on corroborating fields.',
      siteRelationship: 'target-match'
    };
  }
  // Confirmed: IP observed answering captured traffic.
  if (isIp && observedIps.has(lower)) {
    const hits = observedIpCounts.get(lower) || 1;
    return {
      connection: 'confirmed',
      basis: `This address answered ${hits} captured request${hits === 1 ? '' : 's'} during the scan, so it is infrastructure the scanned page actually used. The registration record below identifies the network operator.`,
      uncertainty: 'The operator named in registration data owns the network block; that is not the same as operating the website or its content.',
      siteRelationship: 'observed-in-traffic'
    };
  }
  // Confirmed: same registrable domain as the scanned page or a domain target.
  if (!isIp && valueReg && valueReg.includes('.')) {
    if (siteReg && valueReg === siteReg) {
      return {
        connection: 'confirmed',
        basis: `"${valueHost || lower}" sits under the same registered domain (${siteReg}) as the scanned page (${siteHost}). One registrant controls that domain name.`,
        uncertainty: 'A single registrant can still delegate subdomains or services to third parties.',
        siteRelationship: 'same-site-domain'
      };
    }
    for (const tr of targetRegs) {
      if (valueReg === tr) {
        return {
          connection: 'confirmed',
          basis: `"${valueHost || lower}" sits under the same registered domain (${tr}) as an entered target.`,
          uncertainty: 'Sharing a registered domain with the target ties the value to the target\'s domain; it does not by itself tie it to the target as a person.',
          siteRelationship: 'same-target-domain'
        };
      }
    }
  }

  // Possible: corroboration or same-domain names in returned evidence.
  const cross = results.find(r => r.kind === 'cross-record' && r.outcome === 'analysis' && (r.occurrences || []).length > 1);
  if (cross) {
    const distinct = new Set((cross.occurrences || []).map(o => o.url).filter(Boolean));
    if (distinct.size > 1) {
      return {
        connection: 'possible',
        basis: `The same value appears in ${cross.occurrences.length} captured records across ${distinct.size} distinct sources. That overlap makes the records worth reading together.`,
        uncertainty: 'The same string in several records does not prove common ownership or identity. Corroborating fields are required.',
        siteRelationship: 'corroborated'
      };
    }
  }
  const ts = results.find(r => r.kind === 'timestamp' && (r.correlated || []).length > 0);
  if (ts) {
    return {
      connection: 'possible',
      basis: `The timestamp converted cleanly and ${ts.correlated.length} other timestamp(s) from the same source sit near it, so the events can be read as a sequence.`,
      uncertainty: 'Proximity in time suggests related events; it does not prove one caused the other.',
      siteRelationship: 'time-correlated'
    };
  }
  const cert = results.find(r => r.kind === 'cert-transparency' && r.outcome === 'findings' && (r.names || []).length);
  if (cert) {
    const related = cert.names.filter(n => {
      const reg = registrableDomain(String(n).replace(/^\*\./, ''));
      return reg && (reg === valueReg || (siteReg && reg === siteReg) || targetRegs.has(reg));
    });
    if (related.length) {
      return {
        connection: 'possible',
        basis: `Certificate transparency returned ${related.length} name(s) under the same registered domain (${registrableDomain(String(related[0]).replace(/^\*\./, ''))}): ${related.slice(0, 4).join(', ')}. Certificates are issued to whoever controls the domain at issuance time.`,
        uncertainty: 'Shared certificates show names under one registration; they do not prove the same person operates every service on them.',
        siteRelationship: 'shared-cert-domain'
      };
    }
  }
  if (f.type === 'email') {
    const dom = lower.split('@')[1];
    for (const t of targets) {
      if (t.type === 'email' && t.norm.split('@')[1] === dom) {
        return {
          connection: 'possible',
          basis: `The address shares its domain (${dom}) with the email target "${t.raw}".`,
          uncertainty: 'A shared mail domain ties the address to the same provider or organization; it does not tie it to the target as a person.',
          siteRelationship: 'shared-email-domain'
        };
      }
    }
  }
  // Possible: an unobserved IP with a real network registration is still
  // only a lead, never a confirmation. Shared hosting proves nothing.
  const rdap = results.find(r => r.kind === 'rdap-ip' && r.outcome === 'findings' && (r.name || (r.entities || []).length));
  if (rdap && isIp) {
    return {
      connection: 'possible',
      basis: `The address was not seen answering captured traffic, but its network registration identifies "${rdap.name || rdap.entities.map(e => e.name || e.handle).filter(Boolean)[0] || 'a registered network'}". That gives a concrete organization to check manually.`,
      uncertainty: 'Registration data names the network operator of the block. Shared hosting and cloud providers mean the operator is often unrelated to the site being investigated.',
      siteRelationship: 'unobserved-registered'
    };
  }

  // Lookups answered but nothing ties the value to the page or targets.
  return {
    connection: 'none',
    basis: 'The lookups succeeded and the returned records are kept below, but nothing in them ties this value to the scanned page or to an investigation target. Returned data is not a connection.',
    uncertainty: 'A manual review of the returned records may still find a thread the automated checks cannot see.',
    siteRelationship: 'none-established'
  };
}
