// CLOCKEDF12 page observer. Registered as a MAIN-world content script at
// document_start while a scan is active. Records DOM changes and user
// interactions into window.__cf12Watch for harvest when monitoring stops.
// Read-only: it never modifies the page, never blocks events, never runs
// page code.
(() => {
  if (window.__cf12Watch) return;
  const store = { mutations: [], interactions: [], dropped: 0, idropped: 0, observerError: null };
  try { Object.defineProperty(window, '__cf12Watch', { value: store, configurable: true }); }
  catch { window.__cf12Watch = store; }

  const desc = (el) => {
    if (!el || el.nodeType !== 1) return String((el && el.nodeName) || 'text').toLowerCase();
    let d = el.tagName.toLowerCase();
    if (el.id) d += '#' + el.id;
    if (typeof el.className === 'string' && el.className.trim()) {
      d += '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.');
    }
    return d.slice(0, 120);
  };

  try {
    const mo = new MutationObserver(muts => {
      for (const m of muts) {
        if (store.mutations.length >= 200) { store.dropped++; continue; }
        if (m.type === 'characterData') {
          const before = (m.oldValue || '').trim().slice(0, 200);
          const after = (m.target.nodeValue || '').trim().slice(0, 200);
          if (before !== after && (before.length > 2 || after.length > 2)) {
            store.mutations.push({ kind: 'text', target: desc(m.target.parentElement), before, after, time: Date.now() });
          }
        } else if (m.type === 'attributes') {
          const el = m.target;
          const after = String(el.getAttribute(m.attributeName) ?? '').slice(0, 200);
          const before = (m.oldValue || '').slice(0, 200);
          if (before !== after) {
            store.mutations.push({ kind: 'attr', target: desc(el), attribute: m.attributeName, before, after, time: Date.now() });
          }
        } else if (m.type === 'childList') {
          m.addedNodes.forEach(n => {
            if (store.mutations.length >= 200) { store.dropped++; return; }
            if (n.nodeType === 1) {
              const text = (n.textContent || '').trim().slice(0, 200);
              if (text.length > 2) store.mutations.push({ kind: 'added', target: desc(n), text, time: Date.now() });
            } else if (n.nodeType === 3) {
              const text = (n.nodeValue || '').trim().slice(0, 200);
              if (text.length > 2) store.mutations.push({ kind: 'text', target: desc(n.parentElement), before: '', after: text, time: Date.now() });
            }
          });
        }
      }
    });
    mo.observe(document, {
      childList: true, subtree: true, attributes: true, characterData: true,
      attributeOldValue: true, characterDataOldValue: true
    });
  } catch (e) { store.observerError = String(e.message || e); }

  window.addEventListener('click', (ev) => {
    if (store.interactions.length >= 100) { store.idropped++; return; }
    try {
      const el = (ev.target && ev.target.closest)
        ? (ev.target.closest('button, a, input[type="submit"], [role="button"]') || ev.target)
        : ev.target;
      store.interactions.push({
        kind: 'click', target: desc(el),
        text: String((el && (el.innerText || el.value)) || '').trim().slice(0, 80),
        time: Date.now()
      });
    } catch { /* never interrupt the page */ }
  }, true);

  window.addEventListener('submit', (ev) => {
    if (store.interactions.length >= 100) { store.idropped++; return; }
    try {
      store.interactions.push({
        kind: 'submit', target: desc(ev.target),
        action: (ev.target && ev.target.action) || null,
        time: Date.now()
      });
    } catch { /* never interrupt the page */ }
  }, true);
})();
