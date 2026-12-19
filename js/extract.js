// CLOCKEDF12 extraction engine.
// Pure functions: no chrome APIs here, so this module is testable in Node.

export const PATTERNS = {
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
  // Candidate IPv6 forms (full, compressed, bracketed, IPv4-mapped tail).
  // Every candidate is validated by parseIpv6 before it is accepted; the
  // pattern alone is deliberately permissive so compressed forms are seen.
  // Candidate IPv6 runs. Deliberately permissive (maximal runs of hex
  // groups, colons, and IPv4 tails, optionally bracketed); every candidate
  // is then validated by parseIpv6, so times, versions, and MAC addresses
  // are rejected while compressed and bracketed forms survive.
  ipv6: /\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f.]{0,39}){2,}\]?/g,
  uuid: /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b/g,
  url: /\bhttps?:\/\/[^\s"'<>\\)\]]{4,}\b/g,
  path: /(?<![\w/.])(?:\/[\w.@~+-]+){2,}\/?/g,
  unixTsSec: /\b1[5-9]\d{8}\b/g,      // 2017..2033 in seconds
  unixTsMs: /\b1[5-9]\d{11}\b/g,       // 2017..2033 in milliseconds
  jwtLike: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g
};

// ---------------------------------------------------------------------------
// Email candidate validation. The pattern match is only a candidate: asset
// filenames ("entity-circle-pile-chat@2x.png"), density suffixes, and CSS
// references routinely look like addresses. A candidate earns email standing
// only after structure, domain, and context checks pass.
// ---------------------------------------------------------------------------

// TLD position occupied by a file extension means the "domain" is a filename.
const FILE_EXTENSION_TLDS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'avif', 'ico', 'bmp', 'tif', 'tiff',
  'css', 'js', 'mjs', 'map', 'json', 'xml', 'html', 'htm', 'txt', 'md', 'pdf',
  'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'wav', 'ogg',
  'zip', 'gz', 'tar', 'csv', 'yaml', 'yml', 'wasm', 'ts', 'jsx', 'tsx', 'vue'
]);

// Retina-density suffix: "@2x", "@3x" immediately before the extension dot.
const DENSITY_SUFFIX_RE = /@[1-4]x\./i;

export function validateEmailCandidate(candidate, context = '') {
  const c = String(candidate || '').trim();
  const reject = (reason) => ({ ok: false, reason });
  if (!c || c.length > 254) return reject('Empty or implausibly long.');
  const at = c.lastIndexOf('@');
  if (at <= 0 || at === c.length - 1) return reject('No usable local part or domain.');
  const local = c.slice(0, at);
  const domain = c.slice(at + 1).toLowerCase();
  // Retina density suffix: "name@2x.png" is a scaled image asset, never mail.
  if (DENSITY_SUFFIX_RE.test('@' + domain)) {
    return reject('The text after the @ is an image density suffix (such as @2x), part of a scaled asset filename, not a domain.');
  }
  const labels = domain.split('.');
  if (labels.some(l => !l || l.length > 63 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l))) {
    return reject('The domain structure is not valid.');
  }
  if (labels.length < 2) return reject('The domain has no extension.');
  const tld = labels[labels.length - 1];
  if (FILE_EXTENSION_TLDS.has(tld)) {
    return reject(`"${tld}" is a file extension: this is an asset filename, not an email address.`);
  }
  if (!/^[a-z]{2,24}$/.test(tld)) return reject('The final domain segment is not a plausible extension.');
  if (local.length > 64) return reject('The local part is too long to be an email address.');
  if (/^[._%+-]|[._%+-]$/.test(local) || /\.\./.test(local)) return reject('The local part structure is not valid.');
  // Surrounding text: a candidate sitting inside a path or URL segment is an
  // asset reference. Look back for path characters touching the candidate.
  if (context) {
    const before = context.slice(-1);
    if (before === '/' || before === '=') {
      return reject('It appears inside a path or attribute value, consistent with an asset reference, not an address.');
    }
  }
  return { ok: true, reason: null };
}


export const CREDENTIAL_KEY_RE = /pass(word)?|secret|token|session|auth|credential|api[-_]?key|private[-_]?key|cookie|bearer|csrf|xsrf/i;

// Standard XML namespace identifiers (w3.org/2000/svg and similar). These are
// constant strings, not fetched resources, and must never be read as
// investigative discoveries.
export const XML_NS_RE = /^https?:\/\/(www\.)?w3\.org\/(1999|2000|2001|2005)\/[A-Za-z0-9./-]*$/i;
export function isXmlNamespace(url) { return XML_NS_RE.test(String(url || '')); }

// Endpoints whose invocation changes account or session state. Clicking one
// of these must open captured evidence, never fire the request.
export const STATE_CHANGING_RE = /(log[\s_-]?out|sign[\s_-]?out|log[\s_-]?off|delete|deactivate|close[\s_-]?account|remove[\s_-]?account|revoke|reset[\s_-]?password|change[\s_-]?password|terminate[\s_-]?session|destroy[\s_-]?session)/i;
export function isStateChangingUrl(url) { return STATE_CHANGING_RE.test(String(url || '')); }

const AUTH_HINT_RE = /(auth|login|signin|sign[\s_-]?in|oauth|token|session|sso|identity|account)/i;

// What kind of technical resource is this, based on how it was actually
// observed. requested=true means real network traffic; false means the URL
// was only referenced inside source or content.
export function resourceKind({ url = '', cdpType = '', contentType = '', requested = false }) {
  const u = String(url).toLowerCase();
  const ct = String(contentType).toLowerCase();
  if (isXmlNamespace(u)) return 'xml-namespace';
  if (AUTH_HINT_RE.test(u) && requested) return 'auth-request';
  if (requested && (cdpType === 'XHR' || cdpType === 'Fetch' || /json|graphql|\+json/.test(ct))) return 'api-request';
  if (requested && cdpType === 'Stylesheet' || /text\/css/.test(ct) || /\.css(\?|$)/.test(u)) return 'stylesheet';
  if (requested && cdpType === 'Script' || /javascript|ecmascript/.test(ct) || /\.m?js(\?|$)/.test(u)) return 'script-file';
  if (/\.(png|jpe?g|gif|webp|svg|avif|ico)(\?|$)/.test(u) || /image\//.test(ct) || (requested && cdpType === 'Image')) return 'image';
  if (/\.(woff2?|ttf|otf|eot)(\?|$)/.test(u) || /font\//.test(ct) || (requested && cdpType === 'Font')) return 'font';
  if (requested && cdpType === 'Document') return 'document';
  if (requested) return 'request';
  return 'referenced-url';
}

const ANALYTICS_HOSTS = [
  'google-analytics.com', 'googletagmanager.com', 'doubleclick.net',
  'facebook.net', 'connect.facebook.net', 'hotjar.com', 'segment.io',
  'segment.com', 'mixpanel.com', 'amplitude.com', 'sentry.io',
  'clarity.ms', 'fullstory.com', 'newrelic.com', 'nr-data.net',
  'optimizely.com', 'crazyegg.com', 'mouseflow.com', 'datadoghq.com'
];

const CDN_HOSTS = [
  'cloudflare.com', 'cloudfront.net', 'akamaized.net', 'akamai.net',
  'fastly.net', 'jsdelivr.net', 'unpkg.com', 'cdnjs.com', 'gstatic.com',
  'googleapis.com', 'bootstrapcdn.com', 'edgekey.net', 'azureedge.net'
];

export function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ''; }
}

export function classifyHost(url) {
  const h = hostOf(url);
  if (!h) return 'unknown';
  if (ANALYTICS_HOSTS.some(a => h === a || h.endsWith('.' + a))) return 'analytics';
  if (CDN_HOSTS.some(c => h === c || h.endsWith('.' + c))) return 'cdn';
  return 'site';
}

export function isPrivateIp(ip) {
  if (/^(10\.|192\.168\.|127\.|169\.254\.)/.test(ip)) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m && +m[1] >= 16 && +m[1] <= 31) return true;
  if (ip === '0.0.0.0' || ip === '255.255.255.255') return true;
  return false;
}

// Full address-class interpretation for IPv4 and IPv6. Every IP finding
// carries this so the interface can say plainly what kind of address it is
// instead of leaving a bare number behind.
export function ipInfo(ip) {
  const s = String(ip || '');
  if (s.includes(':')) {
    const low = s.toLowerCase();
    // IPv4-mapped IPv6 (::ffff:a.b.c.d): the address is IPv6 on the wire but
    // the meaningful identity is the embedded IPv4 address. Say so plainly.
    const mapped = low.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (mapped) {
      const inner = ipInfo(mapped[1]);
      return { version: 6, ipv4Mapped: true, cls: inner.cls, public: inner.public,
        note: `An IPv4-mapped IPv6 address. The embedded IPv4 address is ${mapped[1]} (${inner.cls}). It identifies the same party as that IPv4 address.` };
    }
    if (low === '::1') return { version: 6, cls: 'loopback', public: false,
      note: 'IPv6 loopback: it refers to the machine itself, never to a remote party.' };
    if (/^fe[89ab]/.test(low)) return { version: 6, cls: 'link-local', public: false,
      note: 'IPv6 link-local: valid only on the local network segment. It cannot identify a remote party.' };
    if (/^f[cd]/.test(low)) return { version: 6, cls: 'unique-local', public: false,
      note: 'IPv6 unique-local: private address space, roughly the IPv6 equivalent of 10.0.0.0/8.' };
    if (/^ff/.test(low)) return { version: 6, cls: 'multicast', public: false,
      note: 'IPv6 multicast: a group address, not a single host.' };
    if (low === '::') return { version: 6, cls: 'unspecified', public: false,
      note: 'The unspecified address. It is a placeholder, not a host.' };
    if (/^2001:db8/.test(low)) return { version: 6, cls: 'documentation', public: false,
      note: 'Documentation-reserved range (2001:db8::/32). It appears in examples, not in real routing.' };
    return { version: 6, cls: 'public', public: true,
      note: 'A public IPv6 address. Registration data (network operator, allocation) may be obtainable through public registries.' };
  }
  if (/^127\./.test(s)) return { version: 4, cls: 'loopback', public: false,
    note: 'Loopback: it refers to the machine itself, never to a remote party.' };
  if (/^10\./.test(s) || /^192\.168\./.test(s) || /^172\.(1[6-9]|2\d|3[01])\./.test(s)) {
    return { version: 4, cls: 'private', public: false,
      note: 'Private address space (RFC 1918). This address exists only inside a local network and says nothing about a public party.' };
  }
  if (/^169\.254\./.test(s)) return { version: 4, cls: 'link-local', public: false,
    note: 'Link-local (automatic) addressing. Valid only on the local segment.' };
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(s)) return { version: 4, cls: 'carrier-grade-nat', public: false,
    note: 'Carrier-grade NAT space (100.64.0.0/10). Used inside ISPs; it does not identify a public endpoint.' };
  if (/^(22[4-9]|23\d)\./.test(s)) return { version: 4, cls: 'multicast', public: false,
    note: 'Multicast group address, not a single host.' };
  if (/^24\d\./.test(s) || s === '255.255.255.255') return { version: 4, cls: 'reserved', public: false,
    note: 'Reserved or broadcast address space.' };
  if (s === '0.0.0.0') return { version: 4, cls: 'unspecified', public: false,
    note: 'The unspecified address. It is a placeholder, not a host.' };
  if (/^192\.0\.0\./.test(s)) return { version: 4, cls: 'reserved', public: false,
    note: 'Protocol-assignment block (192.0.0.0/24), reserved for infrastructure use.' };
  if (/^192\.0\.2\.|^198\.51\.100\.|^203\.0\.113\./.test(s)) return { version: 4, cls: 'documentation', public: false,
    note: 'Documentation-reserved range (TEST-NET). It appears in examples, not in real routing.' };
  return { version: 4, cls: 'public', public: true,
    note: 'A public IPv4 address. Registration data (network operator, allocation) may be obtainable through public registries.' };
}

// ---------------------------------------------------------------------------
// Sensitive-value classification. Detection is by format and context, not by
// literal key names alone. Classes:
//   confirmed-credential : functions as an account password, session token, or
//                          signing key based on the field that carries it
//   potential-credential : credential-shaped by format (token structure, long
//                          high-randomness string) but the field gives no proof
//   auth-metadata        : supports authentication (CSRF/nonces, expiry and
//                          scheme fields) without being a usable secret itself
//   ordinary-identifier  : identifies a record but grants no access
//   unknown              : no sensitivity signal
// ---------------------------------------------------------------------------

const CONFIRMED_KEY_RE = /pass(word)?|passwd|pwd|secret|private[-_]?key|api[-_]?key|access[-_]?key|session[-_]?id|sessionid|auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|bearer|authorization/i;
const AUTH_META_KEY_RE = /csrf|xsrf|nonce|token[-_]?type|expires?[-_]?(in|at)?|scope/i;
const POTENTIAL_KEY_RE = /token|session|auth|credential|key/i;
// Long unbroken strings from a token-like alphabet. Length and character mix
// are the signal; a 24+ character base64url run is almost never prose.
const TOKEN_SHAPED_RE = /^[A-Za-z0-9_\-+/=.]{24,}$/;

export function classifySensitivity(key, value) {
  const k = String(key || '');
  const v = String(value ?? '');
  if (!v) return { class: 'unknown', reason: 'No value recorded.' };
  const jwtLike = PATTERNS.jwtLike.test ? new RegExp(PATTERNS.jwtLike.source).test(v) : false;
  if (CONFIRMED_KEY_RE.test(k)) {
    return { class: 'confirmed-credential',
      reason: `The field name "${k}" marks this value as an account credential or session secret. Protected in the interface and in ordinary exports; reveal it only if you need it.` };
  }
  if (AUTH_META_KEY_RE.test(k)) {
    return { class: 'auth-metadata',
      reason: `The field name "${k}" belongs to authentication machinery (a request-signing or expiry value) but is not a standalone account secret.` };
  }
  if (jwtLike) {
    return POTENTIAL_KEY_RE.test(k)
      ? { class: 'confirmed-credential',
          reason: `A JWT-structured value in a field named "${k}". JWT structure plus a credential field name is strong evidence of a live token. Protected; reveal only if needed.` }
      : { class: 'potential-credential',
          reason: 'The value has JSON Web Token structure (three signed segments). Format alone does not prove it is a live credential; many sites ship example or expired tokens.' };
  }
  if (v.length >= 24 && TOKEN_SHAPED_RE.test(v) && /[a-z]/.test(v) && /[A-Z0-9]/.test(v) && POTENTIAL_KEY_RE.test(k)) {
    return { class: 'potential-credential',
      reason: `A long token-shaped string in a field named "${k}". It may be a session or API token, but the field name alone does not confirm it. Not treated as confirmed.` };
  }
  return { class: 'unknown', reason: 'No credential signal in the field name or the value format.' };
}

// Mask a usable secret for display: field name, length, and edge characters
// stay visible so the finding remains identifiable, the usable middle does not.
export function maskSecret(value) {
  const s = String(value ?? '');
  if (s.length <= 8) return '(protected, ' + s.length + ' characters)';
  return s.slice(0, 3) + '...(protected: ' + s.length + ' characters)...' + s.slice(-3);
}

export function isCredentialKey(key) {
  return CREDENTIAL_KEY_RE.test(String(key || ''));
}

export function redactValue(value) {
  const s = String(value ?? '');
  if (s.length <= 4) return '[redacted]';
  return s.slice(0, 2) + '[redacted:' + s.length + ' chars]' + s.slice(-2);
}

// Walk a parsed JSON structure, calling cb(value, path) for every scalar.
export function walkJson(node, cb, path = '', depth = 0) {
  if (depth > 24) return; // hard recursion bound
  if (node === null || node === undefined) { cb(node, path || '(root)'); return; }
  if (Array.isArray(node)) {
    node.forEach((v, i) => walkJson(v, cb, `${path}[${i}]`, depth + 1));
    return;
  }
  if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      walkJson(v, cb, path ? `${path}.${k}` : k, depth + 1);
    }
    return;
  }
  cb(node, path || '(root)');
}

let _fid = 0;
export function resetFindingIds() { _fid = 0; }
function nextId(prefix) { return `${prefix}-${(++_fid).toString(36)}-${Date.now().toString(36)}`; }

// One finding factory. category: connections|identifiers|locations|scripts|page|records
export function makeFinding({ category, type, value, source, context = '', raw = null, redacted = false }) {
  return {
    id: nextId(category),
    category,
    type,
    value: typeof value === 'string' && value.length > 2000 ? value.slice(0, 2000) + '...[truncated]' : value,
    source,          // { url, requestId?, fieldPath?, sourceType, frameUrl? }
    context,
    raw,
    redacted,
    capturedAt: new Date().toISOString(),
    relevance: null, // filled by classify.js
    pivots: [],      // filled by pivots.js
    explanation: null
  };
}

// Validate and normalize an IPv6 candidate. Accepts full, compressed (::),
// bracketed, and IPv4-mapped forms. Returns the normalized lowercase address
// (brackets removed) or null when the candidate is not an IPv6 address.
// Reuses the same group math as the reverse-DNS expansion below, so anything
// accepted here can also be looked up.
export function parseIpv6(candidate) {
  let s = String(candidate || '').trim();
  if (!s) return null;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (!s.includes(':') || s.length > 45) return null;
  const ptr = ipv6ToPtr(s);
  if (!ptr) return null;
  return s.toLowerCase();
}

// Field-name semantics for timestamps. The same number means very different
// things depending on the field that carries it; the explanation must say
// which one this is instead of letting a generic conversion read as a
// registration or creation date.
export function timestampMeaning(keyName) {
  const k = String(keyName || '').toLowerCase();
  if (/expir|ttl|validuntil|valid[-_]?until|max[-_]?age/.test(k)) {
    return { kind: 'expiration', note: 'This is an expiration field: it records when the application considers something stale. It is not a creation, registration, or activity timestamp for any person.' };
  }
  if (/creat|regist|join|signup|sign[-_]?up|birth|established|founded/.test(k)) {
    return { kind: 'creation', note: 'The field name marks this as a creation time for the record that carries it. Whether that record belongs to the investigation target is a separate question answered by the relationship classification.' };
  }
  if (/updat|modif|edit|chang|touch|refresh/.test(k)) {
    return { kind: 'update', note: 'The field name marks this as a last-modified time for the record, not a creation time.' };
  }
  if (/last[-_]?(login|seen|active|visit)|activity/.test(k)) {
    return { kind: 'activity', note: 'The field name ties this to recorded activity on the record that carries it.' };
  }
  if (/publish|posted|issued/.test(k)) {
    return { kind: 'publication', note: 'The field name marks this as a publication or issue time for the associated content.' };
  }
  return { kind: 'unknown', note: 'The field name does not say what this moment represents. A numeric point in time is not evidence of account creation, activity, or ownership without a supporting field context.' };
}

// Extract typed tokens from an arbitrary string.
export function extractFromText(text, opts = {}) {
  const out = { emails: [], ipv4: [], ipv6: [], uuids: [], urls: [], paths: [], timestamps: [], jwtLike: [], rejectedEmails: [] };
  if (!text || typeof text !== 'string') return out;
  const sample = text.length > 500000 ? text.slice(0, 500000) : text;

  for (const m of sample.matchAll(PATTERNS.email)) {
    const before = m.index > 0 ? sample[m.index - 1] : '';
    const verdict = validateEmailCandidate(m[0], before);
    if (verdict.ok) out.emails.push(m[0]);
    else if (out.rejectedEmails.length < 50) out.rejectedEmails.push({ candidate: m[0], reason: verdict.reason });
  }
  for (const m of sample.matchAll(PATTERNS.ipv4)) {
    if (!isPrivateIp(m[0]) || opts.includePrivate) out.ipv4.push(m[0]);
  }
  for (const m of sample.matchAll(PATTERNS.ipv6)) {
    const norm = parseIpv6(m[0]);
    if (norm) out.ipv6.push(norm);
  }
  for (const m of sample.matchAll(PATTERNS.uuid)) out.uuids.push(m[0]);
  for (const m of sample.matchAll(PATTERNS.url)) out.urls.push(m[0]);
  for (const m of sample.matchAll(PATTERNS.path)) out.paths.push(m[0]);
  for (const m of sample.matchAll(PATTERNS.unixTsSec)) out.timestamps.push({ raw: m[0], unit: 's' });
  for (const m of sample.matchAll(PATTERNS.unixTsMs)) out.timestamps.push({ raw: m[0], unit: 'ms' });
  for (const m of sample.matchAll(PATTERNS.jwtLike)) out.jwtLike.push(m[0]);

  for (const k of Object.keys(out)) out[k] = [...new Set(out[k].map(v => typeof v === 'object' ? JSON.stringify(v) : v))]
    .map(v => { try { return JSON.parse(v); } catch { return v; } });
  return out;
}

// Timestamp conversion: UTC plus US Eastern with correct DST handling.
export function convertTimestamp(raw, unit) {
  let n = Number(raw);
  if (!Number.isFinite(n)) return null;
  const ms = unit === 'ms' ? n : n * 1000;
  const d = new Date(ms);
  if (isNaN(d.getTime())) return null;
  const utc = d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  let eastern = '';
  try {
    eastern = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/New_York', year: 'numeric', month: 'long', day: 'numeric',
      hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true, timeZoneName: 'short'
    }).format(d);
  } catch { eastern = '(timezone conversion unavailable)'; }
  return { unix: n, unit, utc, eastern };
}

export function looksLikeJson(contentType, body) {
  if (contentType && /json|\+json/i.test(contentType)) return true;
  const t = (body || '').trim();
  return (t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'));
}

export function tryParseJson(body) {
  try { return JSON.parse(body); } catch { return null; }
}

// sourceMappingURL reference inside a script body.
export function findSourceMapRef(code) {
  const m = String(code || '').match(/\/\/[#@]\s*sourceMappingURL=([^\s]+)/)
    || String(code || '').match(/\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//);
  return m ? m[1].trim() : null;
}

// Expand an IPv6 address to its ip6.arpa reverse name (nibble form).
export function ipv6ToPtr(ip) {
  const parts = String(ip).split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
  if (tail.length && tail[tail.length - 1].includes('.')) {
    const v4 = tail.pop().split('.').map(Number);
    if (v4.length !== 4 || v4.some(n => isNaN(n))) return null;
    tail.push(((v4[0] << 8) | v4[1]).toString(16), ((v4[2] << 8) | v4[3]).toString(16));
  }
  const missing = 8 - (head.length + tail.length);
  if (parts.length === 1) { if (head.length !== 8) return null; }
  else if (missing < 1) return null;
  const full = [...head, ...Array(Math.max(missing, 0)).fill('0'), ...tail];
  if (full.length !== 8) return null;
  const nibbles = full.map(h => h.padStart(4, '0')).join('');
  if (!/^[0-9a-fA-F]{32}$/.test(nibbles)) return null;
  return nibbles.toLowerCase().split('').reverse().join('.') + '.ip6.arpa';
}

// ---------------------------------------------------------------------------
// Image metadata: real parsing, no inventions.
// Accepts a binary string (each charCode is one byte).
// JPEG: walks APP markers and parses Exif TIFF fields including GPS.
// PNG: reads uncompressed tEXt chunks and notes XMP presence.
// ---------------------------------------------------------------------------

const EXIF_TAGS = {
  0x010e: 'Image description', 0x010f: 'Camera make', 0x0110: 'Camera model',
  0x0112: 'Orientation', 0x0131: 'Software', 0x0132: 'Date modified',
  0x013b: 'Artist', 0x829a: 'Exposure time', 0x829d: 'F-number',
  0x8827: 'ISO', 0x9003: 'Date taken (original)', 0x9004: 'Date digitized',
  0x9286: 'User comment', 0xa434: 'Lens model'
};

export function parseImageMetadata(bin) {
  if (!bin || bin.length < 16) return { format: 'unknown', fields: [], note: 'No readable image data was captured.' };
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i) & 0xff;
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return parseJpegExif(bytes);
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return parsePngText(bytes);
  return { format: 'unknown', fields: [], note: 'No metadata was found in the inspected resource.' };
}

function ascii(bytes, off, len) {
  let s = '';
  for (let i = 0; i < len && off + i < bytes.length; i++) {
    const c = bytes[off + i];
    s += c >= 32 && c < 127 ? String.fromCharCode(c) : '';
  }
  return s.replace(/\0+$/, '').trim();
}

function parseJpegExif(b) {
  const out = { format: 'JPEG', fields: [], gps: null, software: null, note: '' };
  let off = 2, app1 = -1, xmp = false;
  while (off + 4 <= b.length && off < 512 * 1024) {
    if (b[off] !== 0xff) break;
    const marker = b[off + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const len = (b[off + 2] << 8) | b[off + 3];
    if (len < 2) break;
    if (marker === 0xe1 && ascii(b, off + 4, 6) === 'Exif') app1 = off + 10;
    if (marker === 0xe1 && ascii(b, off + 4, 24).includes('xmp')) xmp = true;
    off += 2 + len;
  }
  if (app1 < 0) {
    out.note = xmp
      ? 'An XMP metadata packet is present in this JPEG; its fields are not individually decoded. No EXIF block was found.'
      : 'No metadata was found in the inspected resource.';
    return out;
  }
  const le = ascii(b, app1, 2) === 'II';
  const u16 = o => le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1];
  const u32 = o => le ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0
    : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  try {
    let exifPtr = 0, gpsPtr = 0;
    readIfd(b, app1, app1 + u32(app1 + 4), u16, u32, (tag, value) => {
      if (tag === 0x8769) { exifPtr = value; return; }
      if (tag === 0x8825) { gpsPtr = value; return; }
      pushExifField(out, tag, value);
    });
    if (exifPtr) readIfd(b, app1, app1 + exifPtr, u16, u32, (tag, value) => pushExifField(out, tag, value));
    if (gpsPtr) {
      const gps = readGps(b, app1, app1 + gpsPtr, u16, u32);
      if (gps) out.gps = gps;
    }
    out.software = out.fields.find(f => f.key === 'Software')?.value || null;
    out.note = (out.fields.length || out.gps) ? '' : 'An EXIF block is present but contains no readable fields.';
  } catch (e) {
    out.note = 'The EXIF block could not be parsed: ' + String(e.message || e);
  }
  return out;
}

function pushExifField(out, tag, value) {
  const name = EXIF_TAGS[tag];
  if (!name || value === null || value === '') return;
  out.fields.push({ key: name, value: String(value).slice(0, 200) });
}

function readIfd(b, tiff, ifdOff, u16, u32, cb) {
  if (ifdOff <= 0 || ifdOff + 2 > b.length) return;
  const count = u16(ifdOff);
  for (let i = 0; i < count && i < 120; i++) {
    const e = ifdOff + 2 + i * 12;
    if (e + 12 > b.length) break;
    const tag = u16(e), type = u16(e + 2), num = u32(e + 4);
    if (tag === 0x8769 || tag === 0x8825) { cb(tag, u32(e + 8)); continue; }
    let value = null;
    if (type === 2) {
      const strOff = num > 4 ? tiff + u32(e + 8) : e + 8;
      value = ascii(b, strOff, Math.min(num, 200));
    } else if (type === 3 && num === 1) value = u16(e + 8);
    else if (type === 4 && num === 1) value = u32(e + 8);
    if (value !== null && value !== '') cb(tag, value);
  }
}

function readGps(b, tiff, gpsOff, u16, u32) {
  let latRef = 'N', lonRef = 'E';
  const count = u16(gpsOff);
  const readTriplet = (wanted) => {
    for (let i = 0; i < count && i < 60; i++) {
      const e = gpsOff + 2 + i * 12;
      if (e + 12 > b.length) break;
      if (u16(e) !== wanted) continue;
      const off = tiff + u32(e + 8);
      const p = [];
      for (let k = 0; k < 3; k++) p.push(u32(off + k * 8) / (u32(off + k * 8 + 4) || 1));
      return p[0] + p[1] / 60 + p[2] / 3600;
    }
    return null;
  };
  for (let i = 0; i < count && i < 60; i++) {
    const e = gpsOff + 2 + i * 12;
    if (e + 12 > b.length) break;
    if (u16(e) === 0x0001) latRef = ascii(b, e + 8, 2) || 'N';
    if (u16(e) === 0x0003) lonRef = ascii(b, e + 8, 2) || 'E';
  }
  const lat = readTriplet(0x0002), lon = readTriplet(0x0004);
  if (lat === null || lon === null) return null;
  return { lat: (latRef === 'S' ? -1 : 1) * lat, lon: (lonRef === 'W' ? -1 : 1) * lon };
}

function parsePngText(b) {
  const out = { format: 'PNG', fields: [], gps: null, software: null, note: '' };
  let off = 8, xmp = false;
  while (off + 12 <= b.length && off < 1024 * 1024) {
    const len = (b[off] << 24 | b[off + 1] << 16 | b[off + 2] << 8 | b[off + 3]) >>> 0;
    const type = ascii(b, off + 4, 4);
    if (type === 'tEXt' && len > 0 && len < 8000) {
      const bin = [];
      for (let i = 0; i < len; i++) bin.push(b[off + 8 + i]);
      const zero = bin.indexOf(0);
      if (zero > 0) {
        const key = ascii(b, off + 8, zero);
        const val = ascii(b, off + 8 + zero + 1, len - zero - 1);
        if (key && val) {
          if (/xml|xmp/i.test(key)) xmp = true;
          else out.fields.push({ key, value: val.slice(0, 200) });
        }
      }
    }
    if (type === 'iTXt') xmp = true;
    if (type === 'IEND') break;
    off += 12 + len;
  }
  out.software = out.fields.find(f => /software/i.test(f.key))?.value || null;
  if (!out.fields.length) {
    out.note = xmp
      ? 'An XMP packet may be present in this PNG; no plain-text metadata fields were found.'
      : 'No metadata was found in the inspected resource.';
  }
  return out;
}
