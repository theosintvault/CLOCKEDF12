// CLOCKEDF12 explanation engine.
// Explanations are built from the finding's own source, resource kind, and
// captured content. Two findings of the same type must not read identically
// when they came from different contexts.
// Pure module: testable in Node.

import { isStateChangingUrl, ipInfo } from './extract.js';

function shortHost(url) {
  try { return new URL(url).hostname; } catch { return String(url || '').slice(0, 60); }
}

function fileName(url) {
  try { const p = new URL(url).pathname.split('/').filter(Boolean); return p.pop() || new URL(url).hostname; }
  catch { return String(url || '').slice(0, 60); }
}

// Per-request description built from the captured record itself: method,
// host, status, content, size, initiator. Two requests never read alike
// unless their captured records are actually alike.
function describeRequest(f) {
  const src = f.source || {};
  const raw = f.raw || {};
  const host = shortHost(src.url);
  const name = fileName(src.url);
  const method = (typeof f.value === 'string' && f.value.match(/^[A-Z]+/)) ? f.value.match(/^[A-Z]+/)[0] : 'GET';
  const status = raw.status != null ? `answered ${raw.status}` : 'no response captured';
  const mime = f.contentType ? String(f.contentType).split(';')[0] : null;
  const bytes = raw.timing?.bytes ? `${Math.round(raw.timing.bytes / 1024)} KB` : null;
  const bits = [`${method} ${name} from ${host}, ${status}`];
  if (mime) bits.push(mime);
  if (bytes) bits.push(bytes);
  let out = bits.join(', ') + '.';
  const init = raw.initiatorType || f.initiatorType;
  if (init) out += ` Initiated by ${init}.`;
  if (raw.hasBody || raw.bodyStored) out += ' The captured body can be opened, read, and searched from the evidence view.';
  else if (raw.bodyError) out += ` The body was not accessible (${raw.bodyError}).`;
  return out;
}

const SENSITIVITY_INSIGHTS = {
  'confirmed-credential': 'A value that functions as an account credential. Protected by default; reveal it in the evidence view only if you need it.',
  'potential-credential': 'Credential-shaped by format, not confirmed. The field context below says what is actually known.',
  'auth-metadata': 'Part of the site\'s sign-in machinery, not a usable account secret by itself.'
};

const SOURCE_LABELS = {
  'network-response': 'a network response received by the page',
  'network-request': 'a network request sent by the page',
  'response-body': 'the body of a network response',
  'request-body': 'the body of a network request',
  'response-headers': 'the headers of a network response',
  'request-headers': 'the headers of a network request',
  dom: 'the page\'s HTML structure',
  script: 'JavaScript loaded or embedded by the page',
  cookie: 'the browser\'s cookie store for this site',
  storage: 'the browser\'s storage for this site',
  'public-source': 'a public follow-up lookup performed by the extension'
};

// One-line insight shown under each finding without opening anything.
// Contextual: driven by resource kind and source, not just type.
export function quickInsight(f) {
  const kind = f.resourceKind;
  const st = f.source?.sourceType;
  if (f.sensitivity && SENSITIVITY_INSIGHTS[f.sensitivity.class]) return SENSITIVITY_INSIGHTS[f.sensitivity.class];
  if (f.credentialShaped) return 'Credential-shaped value, shown in full. Treat it as live; whether it is exposed beyond your own browser cannot be determined from this observation.';
  switch (kind) {
    case 'xml-namespace': return 'A fixed technical identifier, not a fetched resource. Common in every page that uses SVG or XML.';
    case 'stylesheet': return `Stylesheet from ${shortHost(f.source?.url)}. It controls how the page looks; it is not evidence of a security problem by itself.`;
    case 'script-file': return describeRequest(f) + ' Client-side code is worth reading because it can contain API routes, configuration, and third-party references.';
    case 'auth-request': return describeRequest(f) + ' Its address marks it as account-related; the captured response shows exactly what was exchanged.';
    case 'api-request': return describeRequest(f) + ' This was observed traffic, not a code reference.';
    case 'image': return `A media file from ${shortHost(f.source?.url)}. Its metadata check result is in the evidence.`;
    case 'font': return 'A font file. Ordinary page infrastructure.';
    case 'referenced-url': return 'Referenced in source or content but never actually requested during the scan.';
    case 'document': return describeRequest(f);
    case 'request': return describeRequest(f);
  }
  switch (f.type) {
    case 'ipv4': case 'ipv6': {
      const info = ipInfo(f.value);
      return `IPv${info.version} address, ${info.cls}. ${info.note}` + (f.source?.requestId ? ' This one answered a request the page made.' : '');
    }
    case 'email': {
      const dom = String(f.value).split('@')[1] || '';
      const where = f.source?.fieldPath ? ` the field "${f.source.fieldPath}" of` : '';
      const host = f.source?.url ? ` ${shortHost(f.source.url)}` : ' a captured source';
      return `An email address on the domain "${dom}", observed inside${where}${host}. Whether it belongs to the site operator, the signed-in account, or the investigation target is answered by the relationship assessment, not by the address format.`;
    }
    case 'username-candidate': return 'A string carried by a username-like field. A textual match is not a confirmed identity.';
    case 'account-id': return 'A system identifier that can anchor a record to a specific account.';
    case 'timestamp': {
      const field = f.source?.fieldPath ? `"${f.source.fieldPath}"` : 'its field';
      const meaning = f.tsMeaning === 'expiration' ? ' It is an expiration marker set by the application, not a creation or registration time.'
        : f.tsMeaning === 'creation' ? ' The field name marks it as a creation time for the record that carries it.'
        : f.tsMeaning === 'update' ? ' The field name marks it as a last-modified time, not a creation time.'
        : ' The field name does not say which event it marks.';
      return f.converted
        ? `${f.converted.utc}, found in ${field}.${meaning}`
        : `A recorded point in time in ${field}.${meaning}`;
    }
    case 'jwt': return 'Token-structured value. Its sensitivity classification below states what is confirmed and what is not.';
    case 'record-field': {
      const key = String(f.value).split(':')[0] || 'this field';
      const host = f.source?.url ? shortHost(f.source.url) : 'the site';
      return `The field "${key}" in a structured record returned by ${host}. Recorded with its exact path and value; whether it says anything about the investigation target is answered by the relationship assessment.`;
    }
    case 'dom-change': return 'The page changed while monitoring was active. Temporary content can hold information the static view never shows.';
    case 'site-config': return 'A standard site configuration file (robots.txt, sitemap, or manifest). Its purpose is explained in the evidence.';
    case 'sourcemap': return 'A source map can expose the original, readable source behind minified code.';
    case 'image-metadata': return 'Metadata embedded in the image file itself. Only fields actually present are listed.';
    case 'global-state': return 'A browser-side application value. Configuration, not verified personal information.';
    case 'cache-storage': return 'Responses the site saved in Cache Storage, usually for offline or fast loading.';
    case 'cookie': return 'A cookie in your own browser for this site. It describes your session, not another person.';
    case 'local-storage': case 'session-storage': return 'Data this site stored in your browser.';
    case 'structured-data': return 'Machine-readable data the site publishes, which can expose fields the page never displays.';
    case 'hidden-field': return 'A form field present in the HTML but not shown on screen. Often carries internal identifiers or state.';
    case 'comment': return 'A developer comment left in the page source.';
    case 'websocket': return 'A live two-way channel the page opened to a server.';
    case 'form': return 'A form the page can submit. Fields and destination are in the evidence.';
    case 'frame': return 'An embedded frame from another origin. Its contents were not accessible; its traffic was still captured.';
  }
  if (st === 'response-body') return 'Observed inside data the server actually returned to the browser.';
  if (st === 'script') return 'Observed inside JavaScript source. References in code are not the same as observed traffic.';
  return 'Captured during the scan. Source and context are below.';
}

const TYPE_DESCRIPTIONS = {
  email: 'An email address. It may belong to the site operator, a contact address, a logged-in account, or the person being investigated. Context decides which.',
  ipv4: 'An IPv4 network address. On its own it identifies a server or service endpoint, not a person.',
  ipv6: 'An IPv6 network address. On its own it identifies a server or service endpoint, not a person.',
  uuid: 'A UUID, a system-generated identifier. Shared UUID formats across sites are common and prove nothing by themselves.',
  url: 'A web address referenced by this page or its code.',
  path: 'A directory or file path on a web server. A path appearing in source does not mean the location is publicly browsable.',
  timestamp: 'A Unix timestamp, a numeric point in time recorded by a system.',
  jwt: 'A value with the structure of a JSON Web Token, typically used for sessions or API authorization.',
  'json-field': 'A field inside a structured data response returned by the site.',
  cookie: 'A cookie set for this site in your browser.',
  'local-storage': 'A value stored in this browser\'s local storage for this site.',
  'session-storage': 'A value stored in this browser\'s session storage for this tab.',
  indexeddb: 'A database stored in this browser by this site.',
  comment: 'An HTML comment left in the page source, visible to anyone who inspects it.',
  'hidden-field': 'A form field present in the page but not displayed on screen.',
  metadata: 'Page metadata embedded in the document head.',
  'structured-data': 'Machine-readable structured data (such as JSON-LD) embedded for search engines and other consumers.',
  'script-ref': 'A JavaScript file loaded by the page.',
  'script-config': 'A configuration object found inside JavaScript source.',
  request: 'A network request made by the page.',
  redirect: 'A redirect from one address to another.',
  websocket: 'A WebSocket connection, a persistent two-way channel opened by the page.',
  'account-id': 'A numeric or system identifier carried by a record field.',
  'username-candidate': 'A string carried by a field whose name suggests it functions as a username.',
  form: 'An HTML form present on the page.',
  frame: 'An embedded frame, typically loading content from another origin.',
  'domain-ref': 'A domain surfaced through automated follow-up research.',
  'rdap-ip': 'Public network registration data for an IP address.',
  'rdap-domain': 'Public registration data for a domain name.',
  dns: 'A public DNS record.',
  'cert-transparency': 'A public certificate transparency record showing certificates issued for a domain.',
  archive: 'A capture record from a public web archive.',
  'record-field': 'A field inside a structured record returned to the browser, kept with its exact key, value, and location.',
  'dom-change': 'A change to the page observed while monitoring was active, with before and after values where available.',
  'site-config': 'A standard configuration file (robots.txt, sitemap.xml, or the web app manifest) fetched as a clearly identified public-resource check.',
  sourcemap: 'A source map connecting minified code back to its original source files.',
  'image-metadata': 'Metadata embedded in an image file (EXIF or PNG text fields), parsed from the captured bytes.',
  'global-state': 'A value on the page\'s global JavaScript object, read without invoking any application code.',
  'cache-storage': 'An entry in the Cache Storage API, which holds responses the site saved for later use.'
};

export function explainFinding(finding) {
  const src = finding.source || {};
  const parts = {};
  const shown = typeof finding.value === 'string' ? finding.value : JSON.stringify(finding.value);
  const valueLead = `The finding itself: ${shown.length > 160 ? shown.slice(0, 160) + '...' : shown}`;

  parts.what = `${valueLead}\n${describeWhat(finding)}`;
  if (finding.sensitivity && finding.sensitivity.class !== 'unknown') {
    parts.sensitivity = `Classification: ${finding.sensitivity.class}. ${finding.sensitivity.reason}` +
      (finding.sensitivity.class === 'confirmed-credential'
        ? ' The usable value is masked in this interface and in ordinary exports; the field name, source, length, and edge characters are preserved so the finding stays identifiable. You can reveal the value in the evidence view while this session is open.'
        : '');
  }
  parts.where = describeWhere(finding, src);
  parts.why = describeWhy(finding);
  parts.contains = describeContents(finding);
  parts.related = describeRelation(finding);
  parts.unusual = describeUnusual(finding);
  parts.pivot = finding.pivots && finding.pivots.length
    ? 'This finding opened follow-up research. The results, including any failed lookups, are listed below with their own sources.'
    : 'No supported follow-up direction was identified for this finding.';
  parts.followUp = describeFollowUp(finding);

  return parts;
}

// Short explanation first: what was investigated, what came back, what it
// established, and what is still unknown. Built from the actual pivot
// records and the relationship assessment, never from boilerplate.
function describeFollowUp(f) {
  const results = f.pivots || [];
  if (!f.pivotTrigger && !results.length) return null;
  const a = f.pivotAssessment || null;
  const lines = [];
  if (f.pivotTrigger) lines.push(`Why it was followed up: ${f.pivotTrigger}`);
  if (results.length) {
    lines.push('What was investigated: ' + results.map(r =>
      `${r.label} (searched ${r.searched || 'the value'} via ${describePivotSource(r.source)}: ${OUTCOME_PHRASES[r.outcome] || r.outcome || 'no outcome recorded'})`
    ).join(' '));
  } else {
    lines.push('What was investigated: the follow-up produced no lookup records.');
  }
  if (a) {
    const label = CONNECTION_PHRASES[a.connection] || a.connection;
    lines.push(`What was established: ${label} ${a.basis}`);
    lines.push(`What remains unknown: ${a.uncertainty}`);
  } else if (results.length) {
    lines.push('What was established: no relationship assessment was recorded.');
  }
  return lines.join('\n');
}

const OUTCOME_PHRASES = {
  findings: 'returned evidence',
  'no-findings': 'answered with nothing relevant',
  failed: 'failed',
  unsupported: 'not supported for this value',
  'limit-reached': 'skipped because the investigation limit was reached',
  analysis: 'local analysis, no outside service'
};

const CONNECTION_PHRASES = {
  confirmed: 'CONFIRMED CONNECTION.',
  possible: 'POSSIBLE CONNECTION.',
  none: 'NO CONNECTION ESTABLISHED.',
  incomplete: 'LOOKUP INCOMPLETE.'
};

function describePivotSource(src) {
  if (!src) return 'an unrecorded source';
  if (src === 'extension analysis') return 'local analysis inside the extension';
  if (src === 'extension captured data') return 'the data captured during the scan';
  if (src === 'extension policy') return 'extension policy';
  try { return `the public source ${new URL(src).hostname}`; } catch { return src; }
}

function describeWhat(f) {
  if (f.resourceKind === 'xml-namespace') {
    return 'An XML namespace identifier. It is a constant string that tells the browser which markup vocabulary is in use (here, most likely SVG). It is never fetched from the network and it is not an API, a directory, or a discovery.';
  }
  if (f.resourceKind === 'stylesheet') return describeRequest(f) + ' A stylesheet controls how the page looks.';
  if (f.resourceKind === 'script-file') return describeRequest(f) + ' A JavaScript file carries the page\'s client-side logic and can contain API routes, configuration, and third-party service references. The captured source is readable in the evidence view.';
  if (f.resourceKind === 'auth-request') return describeRequest(f) + ' Its address marks it as authentication-related. Authentication traffic is normal on sites with accounts; its presence alone is not a vulnerability.';
  if (f.resourceKind === 'api-request') return describeRequest(f) + ' This was observed traffic, not a reference in source code.';
  if (f.resourceKind === 'document' || f.resourceKind === 'request') return describeRequest(f);
  if (f.resourceKind === 'referenced-url') return 'A web address found inside source code or content. It was referenced, not requested, during the scan.';
  return TYPE_DESCRIPTIONS[f.type] || `A value of type "${f.type}".`;
}

function describeWhere(f, src) {
  const bits = [];
  if (src.url) bits.push(`Source: ${src.url}`);
  if (src.fieldPath) bits.push(`Exact field: ${src.fieldPath}`);
  if (src.sourceType) bits.push(`Found in ${SOURCE_LABELS[src.sourceType] || src.sourceType}.`);
  if (src.requestId) bits.push(`Original request identifier: ${src.requestId}.`);
  if (src.frameUrl && src.frameUrl !== src.url) bits.push(`Inside frame: ${src.frameUrl}`);
  if (f.credentialShaped) bits.push('This value looks like a credential. It is shown in full because it is evidence from your own browser; treat it as live and protect the export file accordingly.');
  if (f.observedVia === 'source-reference') bits.push('This was referenced in source material, not observed as live traffic.');
  if (f.observedVia === 'network-traffic') bits.push('This was observed in actual network traffic.');
  if (src.sourceType === 'public-source') {
    bits.push('This came from an external public-source lookup, not from the scanned page. Public-source data is a lead for further research; it does not confirm a connection to the page or to any target.');
    if (f.surfacedBy) bits.push(`It surfaced through follow-up research on "${f.surfacedBy.value}" (${f.surfacedBy.lookupLabel || 'an earlier lookup'}).`);
  }
  return bits.join(' ') || 'The exact source was not recorded.';
}

function describeWhy(f) {
  const kind = f.resourceKind;
  const st = f.source?.sourceType;
  if (kind === 'stylesheet') return `The browser downloaded this stylesheet to render ${shortHost(f.source?.url)}. Every styled page produces findings like this.`;
  if (kind === 'script-file') {
    const init = f.raw?.initiatorType ? ` Initiated by ${f.raw.initiatorType}.` : '';
    return `The page loads this file to run its client-side behavior.${init} Script references also appear when one script mentions another.`;
  }
  if (kind === 'auth-request') return 'Pages with accounts exchange sign-in, session, or token traffic. This request is part of that machinery.';
  if (kind === 'api-request') return 'The page asked a server for data or sent data to one while the monitor was attached.';
  if (kind === 'xml-namespace') return 'It is hard-coded into the markup vocabulary. It appears in page source everywhere SVG or XML is used.';
  if (kind === 'cdn' || f.hostClass === 'cdn') return 'Content-delivery infrastructure exists to serve assets quickly. Resources like this are operated for the website, not by the person using it.';
  if (f.type === 'cookie') return 'The site stored this in your browser to keep session or preference state between page loads.';
  if (f.type === 'local-storage' || f.type === 'session-storage') return 'The site wrote this value into your browser storage while the page ran.';
  if (st === 'response-body') return 'A server returned this to the browser in response to a request the page made.';
  if (st === 'script') return 'It appears in JavaScript source loaded by the page, which means the site\'s code references it.';
  if (st === 'dom') return 'It is part of the page\'s HTML structure as delivered to the browser.';
  return 'Browsers encounter and retain information like this during ordinary page operation.';
}

function describeContents(f) {
  // Summarize what is actually inside, using captured material, not theory.
  if (f.type === 'request' && f.raw) {
    const bits = [];
    if (f.raw.status) bits.push(`The server answered with status ${f.raw.status}.`);
    if (f.raw.remoteIP) bits.push(`It was served by ${f.raw.remoteIP}.`);
    if (f.raw.timing?.bytes) bits.push(`${f.raw.timing.bytes} bytes transferred.`);
    if (f.raw.hasBody) bits.push('A response body was captured and can be opened in the evidence viewer.');
    else if (f.raw.bodyError) bits.push(`The response body was not accessible: ${f.raw.bodyError}.`);
    else bits.push('No response body was captured for this request.');
    return bits.join(' ');
  }
  if (f.type === 'ipv4' || f.type === 'ipv6') {
    const info = ipInfo(f.value);
    const role = f.source?.requestId
      ? 'This address answered a request the page made, so it is the server infrastructure behind that resource.'
      : 'This address was found inside content or code; it was not observed answering traffic.';
    const owner = (f.pivots || []).find(p => p.kind === 'rdap-ip' && p.outcome === 'findings');
    const ownerText = owner ? ` Public registration: ${owner.name || owner.handle || 'record retrieved'}${owner.country ? ', ' + owner.country : ''}. Registration describes the network operator, not a person.` : '';
    return `${info.note} ${role}${ownerText}`;
  }
  if (f.type === 'uuid') {
    return 'A version-4 UUID is 122 bits of randomness: two unrelated systems generating the same one is effectively impossible, but the same UUID FORMAT is used everywhere, so a UUID on its own proves nothing. What matters is whether this exact value reappears across records or sites. That check is done against the captured data and reported in the relationship section; nothing beyond it is assumed.';
  }
  if (f.type === 'structured-data' || f.type === 'json-field') return 'The actual fields and values are shown in the original evidence below.';
  if (f.type === 'form') return f.context || 'The form fields are listed in the evidence.';
  if (f.type === 'timestamp' && f.converted) return `It converts to ${f.converted.utc} (${f.converted.eastern}). What event it marks depends on the field it lives in${f.source?.fieldPath ? ` ("${f.source.fieldPath}")` : ''}; without surrounding context the exact event cannot be confirmed.`;
  if (f.type === 'email') {
    const dom = String(f.value).split('@')[1] || '';
    return `An address on the domain "${dom}". Whether it is a contact address, the site operator, an account belonging to the visitor, or the investigation target depends on where it appeared; the relationship assessment reflects that context.`;
  }
  if (f.credentialShaped) return 'The full value is shown in the evidence. A credential\'s presence in accessible material is worth attention, but detection is not confirmation of a vulnerability: many such values are only ever visible to the account they belong to, inside that user\'s own browser.';
  return 'The captured value is shown in the original evidence below, with the field and location it came from.';
}

function describeRelation(f) {
  const rel = f.relevance || { level: 'unknown', reason: 'Not yet evaluated.' };
  const relLabel = {
    direct: 'Directly related',
    potential: 'Potentially related',
    unrelated: 'Unrelated',
    unknown: 'Cannot determine'
  }[rel.level] || 'Cannot determine';
  let out = `${relLabel}. ${rel.reason}`;
  if (f.corroboration) out += ' ' + f.corroboration.note;
  return out;
}

function describeUnusual(f) {
  if (f.credentialShaped) {
    return 'This involves a credential-shaped value. Its presence in accessible source material is worth attention, but detection is not confirmation of a vulnerability: many such values are only ever visible to the account they belong to, inside that user\'s own browser. Whether this exposure extends beyond the current session cannot be determined from this observation alone.';
  }
  if (f.resourceKind === 'xml-namespace' || f.resourceKind === 'stylesheet' || f.resourceKind === 'font') {
    return 'No. This is normal page infrastructure.';
  }
  if (f.resourceKind === 'auth-request') {
    return 'Authentication traffic is expected on sites with accounts. Nothing about its presence indicates a problem by itself.';
  }
  if (f.type === 'hidden-field') {
    return 'Hidden fields are common and usually carry routine state. Occasionally they expose internal identifiers, which is why they are recorded.';
  }
  if (f.type === 'comment') {
    return 'Usually harmless. Occasionally comments record internal names, ticket references, or leftover implementation details the authors did not intend to publish.';
  }
  return 'Nothing in the captured evidence marks this as anomalous. If the context changes (for example, a matching investigation target is added), it will be reassessed.';
}
