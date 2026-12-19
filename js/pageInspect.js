// CLOCKEDF12 in-page inspection.
// This function is serialized and injected with chrome.scripting.executeScript
// in the MAIN world, so it must be fully self-contained: no imports.

export function inspectPage() {
  const out = {
    url: location.href,
    title: document.title,
    comments: [],
    hiddenFields: [],
    hiddenElements: 0,
    metadata: [],
    structuredData: [],
    embeddedJson: [],
    forms: [],
    dataAttributes: [],
    scriptRefs: [],
    inlineScripts: [],
    frames: [],
    shadowHosts: 0,
    localStorage: [],
    sessionStorage: [],
    indexedDb: null,
    indexedDbError: null,
    cacheStorage: [],
    globalState: [],
    manifestUrl: null,
    limitations: []
  };

  const cap = (arr, n) => arr.slice(0, n);
  const MAX = 200;

  try {
    const link = document.querySelector('link[rel="manifest"]');
    out.manifestUrl = link ? link.href : null;
  } catch { /* optional */ }

  try {
    // Browser-side application state: global values that differ from a fresh
    // window. Getters are never invoked; unserializable values are noted.
    const probe = document.createElement('iframe');
    probe.style.display = 'none';
    probe.src = 'about:blank';
    document.documentElement.appendChild(probe);
    const base = new Set(Object.getOwnPropertyNames(probe.contentWindow));
    probe.remove();
    for (const k of Object.getOwnPropertyNames(window)) {
      if (base.has(k) || k === '__cf12Watch') continue;
      if (out.globalState.length >= 60) break;
      try {
        const d = Object.getOwnPropertyDescriptor(window, k);
        if (!d || !('value' in d)) { out.globalState.push({ key: k, value: null, note: 'getter not invoked (values are read, never executed)' }); continue; }
        const v = d.value;
        let sv;
        if (v === null || v === undefined || ['string', 'number', 'boolean'].includes(typeof v)) sv = String(v).slice(0, 300);
        else { try { sv = JSON.stringify(v).slice(0, 500); } catch { sv = '[' + typeof v + ', not serializable]'; } }
        out.globalState.push({ key: k, value: sv });
      } catch (e) { out.globalState.push({ key: k, value: null, note: 'unreadable: ' + String(e.message || e) }); }
    }
  } catch (e) { out.limitations.push('Global state scan failed: ' + e.message); }

  // Cache Storage: names and the URLs each cache holds (best effort, async).
  const cachePromise = (async () => {
    try {
      if (!('caches' in window)) { out.limitations.push('CacheStorage is not available in this context.'); return; }
      const names = await caches.keys();
      for (const name of names.slice(0, 5)) {
        const info = { name, urls: [], error: null };
        try {
          const c = await caches.open(name);
          const reqs = await c.keys();
          info.urls = reqs.slice(0, 50).map(r => r.url);
        } catch (e) { info.error = String(e.message || e); }
        out.cacheStorage.push(info);
      }
    } catch (e) { out.limitations.push('CacheStorage scan failed: ' + e.message); }
  })();

  try {
    // HTML comments
    const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_COMMENT);
    let node;
    while ((node = walker.nextNode()) && out.comments.length < MAX) {
      const text = node.nodeValue.trim();
      if (text && text.length > 2 && !/^\s*\[if|<!\[endif/.test(text)) {
        out.comments.push(text.slice(0, 500));
      }
    }
  } catch (e) { out.limitations.push('Comment walk failed: ' + e.message); }

  try {
    // Hidden form fields
    document.querySelectorAll('input[type="hidden"]').forEach(el => {
      if (out.hiddenFields.length < MAX) {
        out.hiddenFields.push({ name: el.name || el.id || '(unnamed)', value: (el.value || '').slice(0, 300), form: el.form?.action || null });
      }
    });
    // Visually hidden elements (count only, to bound output)
    out.hiddenElements = document.querySelectorAll('[hidden], [aria-hidden="true"], [style*="display:none"], [style*="display: none"], [style*="visibility:hidden"]').length;
  } catch (e) { out.limitations.push('Hidden field scan failed: ' + e.message); }

  try {
    // Metadata
    document.querySelectorAll('meta[name], meta[property]').forEach(m => {
      if (out.metadata.length < MAX) {
        out.metadata.push({ key: m.getAttribute('name') || m.getAttribute('property'), content: (m.getAttribute('content') || '').slice(0, 400) });
      }
    });
  } catch (e) { out.limitations.push('Metadata scan failed: ' + e.message); }

  try {
    // Structured data + embedded JSON
    document.querySelectorAll('script[type="application/ld+json"]').forEach(s => {
      if (out.structuredData.length < 40) {
        try { out.structuredData.push({ json: JSON.parse(s.textContent), raw: s.textContent.slice(0, 4000) }); }
        catch { out.structuredData.push({ json: null, raw: s.textContent.slice(0, 4000) }); }
      }
    });
    document.querySelectorAll('script[type="application/json"], script[id*="__"][type*="json"]').forEach(s => {
      if (out.embeddedJson.length < 20) {
        try { out.embeddedJson.push({ id: s.id || null, json: JSON.parse(s.textContent) }); }
        catch { /* not parseable: skip */ }
      }
    });
  } catch (e) { out.limitations.push('Structured data scan failed: ' + e.message); }

  try {
    // Forms
    document.querySelectorAll('form').forEach(f => {
      if (out.forms.length < 40) {
        out.forms.push({
          action: f.action || null, method: (f.method || 'get').toUpperCase(),
          fields: [...f.elements].map(el => ({ name: el.name || el.id || null, type: el.type || el.tagName.toLowerCase() })).filter(x => x.name).slice(0, 60)
        });
      }
    });
  } catch (e) { out.limitations.push('Form scan failed: ' + e.message); }

  try {
    // data-* attributes (sampled)
    const withData = document.querySelectorAll('*');
    let count = 0;
    for (const el of withData) {
      if (count >= 300) break;
      for (const attr of el.attributes || []) {
        if (attr.name.startsWith('data-') && attr.value && attr.value.length > 1) {
          out.dataAttributes.push({ element: el.tagName.toLowerCase(), name: attr.name, value: attr.value.slice(0, 200) });
          count++;
          break;
        }
      }
    }
  } catch (e) { out.limitations.push('Data attribute scan failed: ' + e.message); }

  try {
    // Scripts
    document.querySelectorAll('script[src]').forEach(s => out.scriptRefs.push(s.src));
    document.querySelectorAll('script:not([src])').forEach(s => {
      const t = s.textContent.trim();
      if (t && !s.type.includes('json') && t.length < 200000) out.inlineScripts.push(t.slice(0, 50000));
    });
  } catch (e) { out.limitations.push('Script scan failed: ' + e.message); }

  try {
    // Frames (same-origin access only)
    for (const fr of document.querySelectorAll('iframe, frame')) {
      let reachable = false;
      try { reachable = !!(fr.contentDocument && fr.contentDocument.documentElement); } catch { reachable = false; }
      out.frames.push({ src: fr.src || null, sameOriginAccessible: reachable });
    }
  } catch (e) { out.limitations.push('Frame scan failed: ' + e.message); }

  try {
    // Shadow DOM hosts (count only)
    let shadow = 0;
    const all = document.querySelectorAll('*');
    for (const el of all) { if (el.shadowRoot) shadow++; }
    out.shadowHosts = shadow;
  } catch (e) { out.limitations.push('Shadow DOM scan failed: ' + e.message); }

  try {
    for (let i = 0; i < localStorage.length && i < MAX; i++) {
      const k = localStorage.key(i);
      out.localStorage.push({ key: k, value: String(localStorage.getItem(k) ?? '').slice(0, 1000) });
    }
  } catch (e) { out.limitations.push('localStorage inaccessible: ' + e.message); }

  try {
    for (let i = 0; i < sessionStorage.length && i < MAX; i++) {
      const k = sessionStorage.key(i);
      out.sessionStorage.push({ key: k, value: String(sessionStorage.getItem(k) ?? '').slice(0, 1000) });
    }
  } catch (e) { out.limitations.push('sessionStorage inaccessible: ' + e.message); }

  // IndexedDB: enumerate databases and object stores (best effort, async)
  const idbPromise = (async () => {
    try {
      if (!indexedDB.databases) { out.indexedDbError = 'indexedDB.databases() not supported in this browser build.'; return; }
      const dbs = await indexedDB.databases();
      out.indexedDb = [];
      for (const db of cap(dbs, 10)) {
        const info = { name: db.name, version: db.version, stores: [], error: null };
        try {
          const conn = await new Promise((res, rej) => {
            const rq = indexedDB.open(db.name);
            rq.onsuccess = () => res(rq.result);
            rq.onerror = () => rej(rq.error);
            rq.onblocked = () => rej(new Error('open blocked'));
          });
          info.stores = [...conn.objectStoreNames];
          conn.close();
        } catch (e) { info.error = String(e.message || e); }
        out.indexedDb.push(info);
      }
    } catch (e) { out.indexedDbError = String(e.message || e); }
  })();

  return Promise.all([idbPromise, cachePromise]).then(() => out);
}
