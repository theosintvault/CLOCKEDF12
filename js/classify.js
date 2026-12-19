// CLOCKEDF12 relevance classification.
// Compares findings against investigation targets and surrounding evidence.
// Pure module: testable in Node.
//
// Semantics enforced here:
//   - An exact string match proves the string is present. It does not prove
//     the record describes the target. Direct matches are labeled as textual
//     matches unless record context supports more.
//   - Lacking a keyword match is not evidence of unrelatedness. When there is
//     no positive evidence either way, the level is "unknown"
//     (Cannot determine).
//   - "unrelated" requires positive context, such as the finding belonging to
//     known third-party analytics or content-delivery infrastructure.

import { hostOf } from './extract.js';

// Normalize a user-entered target into a typed, comparable form.
export function normalizeTarget(raw) {
  const t = String(raw || '').trim();
  if (!t) return null;
  const lower = t.toLowerCase();
  let type = 'text';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(lower)) type = 'email';
  else if (/^(?:(?:\d{1,3})\.){3}\d{1,3}$/.test(lower)) type = 'ip';
  else if (/^[a-z0-9][a-z0-9.-]+\.[a-z]{2,}$/i.test(lower) && !lower.includes(' ')) type = 'domain';
  else if (/^\+?[\d\s().-]{7,}$/.test(t) && /\d{7,}/.test(t.replace(/\D/g, ''))) type = 'phone';
  else if (/^https?:\/\//i.test(lower)) type = 'url';
  else if (/^[a-z0-9_.-]{2,32}$/i.test(lower) && !lower.includes(' ')) type = 'username';
  return { raw: t, norm: lower, type };
}

function digits(s) { return String(s || '').replace(/\D/g, ''); }

const TEXTUAL_MATCH_NOTE = 'This is an exact textual match: it establishes that the string appears here, not that the surrounding record describes the target. Identity requires corroborating fields.';

// Account-scoped source patterns: data served to the signed-in browser
// account (preferences, viewer state, "me" endpoints). A match here ties the
// finding to whoever is logged in on this machine, which is not necessarily
// the profile being investigated.
const SELF_SCOPE_RE = /job[-_]?seeker|preferences|settings|(^|[\/._-])(me|self|viewer|current[-_]?user|my[-_]?(account|profile))([\/._-]|$)/i;

export function isSelfScoped(finding) {
  const fp = String(finding.source?.fieldPath || '');
  const u = String(finding.source?.url || '');
  return SELF_SCOPE_RE.test(fp) || SELF_SCOPE_RE.test(u);
}

const SELF_SCOPE_NOTE = 'However, it sits in account-scoped data served to the signed-in browser session (settings, preferences, or viewer state), so it may describe the person using this browser rather than the investigated profile. That relationship is not established.';

// Returns { level, reason } where level is one of:
// direct | potential | unrelated | unknown
export function classifyFinding(finding, targets, context = {}) {
  const selfScopedEarly = isSelfScoped(finding);
  const finish = (res) => {
    // A textual match inside the signed-in account's own data never earns a
    // direct attribution to the investigation target.
    if (selfScopedEarly && res.level === 'direct') {
      return { level: 'potential', reason: res.reason + ' ' + SELF_SCOPE_NOTE };
    }
    if (selfScopedEarly && res.level === 'potential' && !res.reason.includes('account-scoped')) {
      return { level: res.level, reason: res.reason + ' ' + SELF_SCOPE_NOTE };
    }
    return res;
  };
  return finish(classifyFindingInner(finding, targets, context));
}

function classifyFindingInner(finding, targets, context = {}) {
  if (!targets || targets.length === 0) {
    return { level: 'unknown', reason: 'No investigation target was entered, so no relationship could be evaluated.' };
  }

  const reasons = [];
  // For record fields the display value is "key: value"; the actual observed
  // value is what must be compared to a target, never the field name.
  const compareValue = finding.rawValue != null ? String(finding.rawValue) : String(finding.value ?? '');
  const value = compareValue.toLowerCase();
  const fieldPath = String(finding.source?.fieldPath || '').toLowerCase();
  const srcUrl = String(finding.source?.url || '').toLowerCase();
  const selfScoped = isSelfScoped(finding);

  for (const t of targets) {
    if (!t) continue;
    // Exact value match
    if (value === t.norm) {
      if (t.type === 'email' && finding.type === 'email') {
        return { level: 'direct', reason: `Exact match to the email target "${t.raw}". An exact email match is strong evidence, but whether this record describes the target still depends on the surrounding source.` };
      }
      if (t.type === 'ip' && (finding.type === 'ipv4' || finding.type === 'ipv6')) {
        return { level: 'direct', reason: `Exact match to the IP target "${t.raw}". This confirms the address appears here; it does not by itself tie a person to this page.` };
      }
      return { level: 'direct', reason: `Exact match to the investigation target "${t.raw}". ${TEXTUAL_MATCH_NOTE}` };
    }
    // Phone: digit-only comparison
    if (t.type === 'phone' && digits(value) && digits(value).length >= 7 && digits(value) === digits(t.norm)) {
      return { level: 'direct', reason: `Digit-for-digit match to the phone target "${t.raw}". ${TEXTUAL_MATCH_NOTE}` };
    }
    // Email local-part or domain match
    if (t.type === 'email' && finding.type === 'email') {
      const [tl, td] = t.norm.split('@');
      const [vl, vd] = value.split('@');
      if (vl === tl && vd === td) return { level: 'direct', reason: `Exact match to the email target "${t.raw}".` };
      if (vl === tl) reasons.push(`Shares the local part "${vl}" with the email target, on a different domain. Common local parts recur across unrelated people, so this is a lead, not a link.`);
      else if (vd === td) reasons.push(`Shares the domain "${vd}" with the email target.`);
    }
    // Username contained in a profile-ish field or URL
    if (t.type === 'username') {
      if (value.includes(t.norm) && t.norm.length >= 4) {
        reasons.push(`Contains the username target "${t.raw}" inside a larger value.`);
      }
      if (fieldPath.includes(t.norm) && t.norm.length >= 4) {
        reasons.push(`The field name itself references "${t.raw}".`);
      }
      if (srcUrl.includes('/' + t.norm) || srcUrl.includes(t.norm + '/')) {
        reasons.push(`The source URL embeds "${t.raw}" as a path segment, which often indicates a profile or account route.`);
      }
    }
    // Domain containment
    if (t.type === 'domain') {
      const h = hostOf(value.startsWith('http') ? value : finding.source?.url || '');
      if (h === t.norm || h.endsWith('.' + t.norm)) {
        reasons.push(`Located on infrastructure under the target domain "${t.raw}".`);
      }
    }
    // URL target vs finding URLs
    if (t.type === 'url' && value.startsWith('http') && value.startsWith(t.norm)) {
      reasons.push(`Falls beneath the target URL "${t.raw}".`);
    }
    // Generic containment, guarded against short noisy tokens
    if ((t.type === 'text' || t.type === 'username') && t.norm.length >= 5 && value.includes(t.norm)) {
      reasons.push(`Contains the text "${t.raw}".`);
    }
  }

  if (reasons.length) {
    return { level: 'potential', reason: reasons.join(' ') };
  }

  // Positive evidence of unrelatedness: known third-party infrastructure.
  if (context.hostClass === 'analytics') {
    return { level: 'unrelated', reason: 'Belongs to a third-party analytics or tagging service used by the website, not to the investigation target.' };
  }
  if (context.hostClass === 'cdn') {
    return { level: 'unrelated', reason: 'Belongs to content-delivery or hosting infrastructure operated for the website, not to the investigation target.' };
  }

  // Absence of a match is not proof of unrelatedness.
  return { level: 'unknown', reason: 'No exact match, field relationship, or source-context connection to any investigation target was found. That absence does not establish the finding is unrelated; there is not enough evidence to classify it either way.' };
}

// Record-sibling pass: a value carried by the same structured record as a
// direct target match (same response, same top-level object) is at least a
// potential association. This is how "the numeric ID attached to the user
// record" is told apart from "an analytics identifier used by the website".
export function linkRecordSiblings(findings) {
  const direct = findings.filter(f => f.relevance?.level === 'direct' && f.source?.fieldPath);
  if (!direct.length) return findings;
  for (const f of findings) {
    if (f.relevance?.level !== 'unknown' && f.relevance?.level !== 'unrelated') continue;
    const fp = f.source?.fieldPath;
    if (!fp) continue;
    for (const d of direct) {
      const dRoot = String(d.source.fieldPath).split('.')[0];
      if (!dRoot || !fp.startsWith(dRoot + '.')) continue;
      if (f.source?.url !== d.source?.url) continue;
      if ((f.source?.requestId || null) !== (d.source?.requestId || null)) continue;
      f.relevance = {
        level: 'potential',
        reason: `Carried by the same record ("${dRoot}") as a direct match on "${d.source.fieldPath}". Record membership suggests association; it does not by itself prove the record describes the target.`
      };
      break;
    }
  }
  return findings;
}

// Corroboration pass: count occurrences of the same normalized value
// across distinct sources, so repeated identifiers can be told apart
// from one-off system values.
export function corroborate(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = f.category + '|' + String(f.value).toLowerCase();
    if (!seen.has(key)) seen.set(key, []);
    seen.get(key).push(f);
  }
  for (const group of seen.values()) {
    if (group.length > 1) {
      const sources = new Set(group.map(g => g.source?.url).filter(Boolean));
      for (const f of group) {
        f.corroboration = {
          occurrences: group.length,
          distinctSources: sources.size,
          note: sources.size > 1
            ? `Appears ${group.length} times across ${sources.size} distinct sources, which suggests a genuine relationship rather than a shared system value.`
            : `Appears ${group.length} times in a single source, consistent with a repeated field or duplicated payload.`
        };
      }
    }
  }
  return findings;
}
