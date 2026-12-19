// CLOCKEDF12 investigative priority ranking.
// Separate from relevance (relationship to a target) and from security
// significance. A finding's rank must be justified by its actual evidence,
// never by alarming words in a filename.
// Levels: high | review | routine | undetermined
// Pure module: testable in Node.

const HIGH = 'high', REVIEW = 'review', ROUTINE = 'routine', UNDETERMINED = 'undetermined';

export const PRIORITY_LABELS = {
  high: 'HIGH INTEREST',
  review: 'WORTH REVIEWING',
  routine: 'ROUTINE',
  undetermined: 'UNDETERMINED'
};

// Placeholder and boilerplate record values: schema samples ("string"),
// booleans, empty structures, and reverse-DNS application keys with opaque
// hashes. They are routine application data, never investigative leads on
// their own.
function isBoilerplateValue(v) {
  const s = String(v ?? '').trim();
  if (!s) return true;
  if (/^(string|number|boolean|bool|object|array|null|true|false|none|unknown|n\/a)$/i.test(s)) return true;
  if (/^\d+$/.test(s) && s.length <= 3) return true;
  // Reverse-DNS application keys ("com.linkedin.20eb4058...") and bare 32+
  // hex blobs: opaque internal identifiers of the application itself.
  if (/^[a-z][a-z0-9]*(\.[a-z0-9]+)+\.[0-9a-f]{16,}$/i.test(s)) return true;
  if (/^[0-9a-f]{32,}$/i.test(s)) return true;
  return false;
}
export { isBoilerplateValue };

export function rankFinding(f) {
  const kind = f.resourceKind;
  const type = f.type;
  const rel = f.relevance?.level;

  // Direct textual matches to an investigation target are the strongest
  // signal the extension can produce, with the textual-match caveat intact.
  if (rel === 'direct') {
    return { level: HIGH, reason: 'Matches an investigation target exactly (a textual match, not a confirmed identity).' };
  }

  // Confirmed credentials (the field or format proves function: password
  // fields, session tokens, signing keys) sitting in page-readable material
  // are the highest-priority sensitivity signal. The user's own cookies are
  // excluded: they describe the user's own session and are expected.
  if (f.sensitivity?.class === 'confirmed-credential' && type !== 'cookie') {
    return { level: HIGH, reason: 'A value that functions as an account credential is present in material the page can read. Whether it is exposed beyond this browser cannot be determined here. ' + (f.sensitivity.reason || '') };
  }
  // Potential credentials (format-shaped only) are NOT automatically high.
  // A token structure without a proving context gets a review slot and an
  // explanation, never an alarm.
  if ((f.sensitivity?.class === 'potential-credential' || (f.credentialShaped && !f.sensitivity)) && type !== 'cookie') {
    return { level: REVIEW, reason: 'A credential-shaped value by format. Format alone does not confirm a live secret; the field context below says what is known. ' + (f.sensitivity?.reason || '') };
  }

  // Recovered original source through a source map is a concrete discovery.
  if (type === 'sourcemap' && f.sourcemap?.recovered) {
    return { level: HIGH, reason: `The source map exposes ${f.sourcemap.sources.length} original source file(s) behind the minified script.` };
  }

  // Corroborated identifiers: same value in multiple distinct records.
  if (f.corroboration && f.corroboration.distinctSources > 1 && ['account-id', 'username-candidate', 'email'].includes(type)) {
    return { level: HIGH, reason: `This identifier appears in ${f.corroboration.occurrences} captured records from ${f.corroboration.distinctSources} distinct sources.` };
  }

  if (rel === 'potential') {
    return { level: REVIEW, reason: 'Has a possible connection to an investigation target that needs human judgment.' };
  }

  switch (type) {
    case 'record-field': {
      // Structured record fields are routine application data by default.
      // Resembling an identifier, a name field, or a timestamp is never a
      // reason to elevate; a supported relationship (handled above), an
      // exact target match, corroboration across distinct sources, or a
      // credential context is. Placeholder values never leave routine.
      const rv = f.rawValue != null ? String(f.rawValue) : String(f.value).replace(/^[^:]+:\s*/, '');
      if (isBoilerplateValue(rv)) {
        return { level: ROUTINE, reason: 'A placeholder or internal application value (a schema sample, a boolean, or an opaque application identifier). It describes the application, not the investigation.' };
      }
      if (f.corroboration && f.corroboration.distinctSources > 1) {
        return { level: REVIEW, reason: `The same field value recurs across ${f.corroboration.distinctSources} distinct captured sources, which makes a coincidence less likely. The relationship still needs human judgment.` };
      }
      return { level: ROUTINE, reason: 'A field from a structured record the site returned. Nothing in the evidence connects this specific value to an investigation target, so it stays routine; the full record remains available in the viewer.' };
    }
    case 'account-id':
      return { level: REVIEW, reason: 'A system identifier that can anchor records to a specific account.' };
    case 'username-candidate':
      return { level: REVIEW, reason: 'Carried by a username-like field; worth checking against the investigation target.' };
    case 'email': {
      // An email shape alone is not elevation. Corroborated addresses are
      // handled above; a lone address in page material is a lead at most.
      if (f.corroboration && f.corroboration.distinctSources > 1) {
        return { level: REVIEW, reason: `The same address appears across ${f.corroboration.distinctSources} distinct captured sources.` };
      }
      return { level: ROUTINE, reason: 'An email-format string with no established connection to an investigation target. Sites embed many addresses (support, asset tooling, examples); this one has no supporting relationship yet.' };
    }
    case 'dom-change':
      return { level: REVIEW, reason: 'The page changed while monitoring was active; temporary content can hold information the static view never shows.' };
    case 'console':
      return /error|warning/i.test(String(f.value).slice(0, 12))
        ? { level: REVIEW, reason: 'The page reported an error or warning while monitored.' }
        : { level: ROUTINE, reason: 'An ordinary console message from the page\'s own code.' };
    case 'websocket':
      return { level: REVIEW, reason: 'A live channel whose frames may carry structured data; captured frames can be opened.' };
    case 'sourcemap':
      return { level: REVIEW, reason: 'A source-map reference was found; whether original sources are recoverable is recorded in the evidence.' };
    case 'image-metadata':
      return { level: REVIEW, reason: 'The image carries embedded metadata, which can reveal software, timestamps, or device details.' };
    case 'comment':
      return { level: REVIEW, reason: 'Developer comments sometimes record internal names, old endpoints, or ticket references.' };
    case 'hidden-field':
      return { level: REVIEW, reason: 'A field present in the HTML but not displayed; often routine state, occasionally an internal identifier.' };
    case 'metadata':
      return /verification|verify/i.test(String(f.value))
        ? { level: REVIEW, reason: 'A site-verification identifier can be a lead toward related properties, but does not by itself prove common ownership.' }
        : { level: ROUTINE, reason: 'Standard page metadata.' };
    case 'global-state':
      return { level: REVIEW, reason: 'A browser-side application value that may contain configuration or account context.' };
    case 'site-config':
      return { level: REVIEW, reason: 'A standard site configuration file that can reference paths or properties worth checking.' };
    case 'form':
      return { level: REVIEW, reason: 'A form shows what the page can send and where; destinations are evidence.' };
    case 'ipv4': case 'ipv6':
      return { level: ROUTINE, reason: 'A network address observed in traffic; it identifies infrastructure, not a person.' };
    case 'timestamp':
      return { level: ROUTINE, reason: 'A numeric point in time; its meaning depends on its field.' };
    case 'jwt':
      return { level: REVIEW, reason: 'A token-structured value in page-readable material. Its sensitivity class and field context determine whether it is a live credential; nothing is assumed.' };
  }

  if (kind === 'xml-namespace' || kind === 'font') {
    return { level: ROUTINE, reason: 'Fixed page infrastructure with no investigative content.' };
  }
  if (kind === 'stylesheet') {
    return { level: ROUTINE, reason: 'Controls page appearance; nothing in the captured content marks it as notable.' };
  }
  if (kind === 'image') {
    return { level: ROUTINE, reason: 'A media resource; its metadata check result is in the evidence.' };
  }
  if (kind === 'script-file') {
    return { level: REVIEW, reason: 'Client-side code can contain endpoints, configuration, and references worth reading.' };
  }
  if (kind === 'api-request') {
    return { level: REVIEW, reason: 'An actual data exchange; the captured response shows exactly what moved.' };
  }
  if (kind === 'auth-request') {
    return { level: REVIEW, reason: 'Account-related traffic; the captured response shows what was exchanged.' };
  }
  if (kind === 'referenced-url') {
    return { level: ROUTINE, reason: 'Referenced in source but never requested; a lead at most.' };
  }
  if (kind === 'request' || kind === 'document') {
    return { level: ROUTINE, reason: 'Ordinary page traffic with nothing anomalous in the captured record.' };
  }

  // Evidence problems keep a finding undetermined rather than ranked down.
  if (f.raw?.bodyError || f.type === 'frame') {
    return { level: UNDETERMINED, reason: 'The relevant evidence could not be fully inspected, so its value cannot be assessed.' };
  }

  return { level: UNDETERMINED, reason: 'There is not enough context to rank this finding yet.' };
}

// Ordering weight for the priority sort.
export function priorityWeight(level) {
  return { high: 0, review: 1, routine: 2, undetermined: 3 }[level] ?? 4;
}
