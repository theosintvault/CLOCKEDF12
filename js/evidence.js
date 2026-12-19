// CLOCKEDF12 evidence store.
// Full response bodies and large captured material live in IndexedDB, not in
// chrome.storage.local, so large investigations are not squeezed into the
// extension storage quota. In-memory session state keeps only previews; the
// panel asks for full evidence on demand.

const DB_NAME = 'clockedf12-evidence';
const STORE = 'bodies';

function openDb() {
  return new Promise((res, rej) => {
    const rq = indexedDB.open(DB_NAME, 1);
    rq.onupgradeneeded = () => {
      if (!rq.result.objectStoreNames.contains(STORE)) rq.result.createObjectStore(STORE);
    };
    rq.onsuccess = () => res(rq.result);
    rq.onerror = () => rej(rq.error);
  });
}

function tx(db, mode, fn) {
  return new Promise((res, rej) => {
    const t = db.transaction(STORE, mode);
    const out = fn(t.objectStore(STORE));
    t.oncomplete = () => res(out?.result !== undefined ? out.result : out);
    t.onerror = () => rej(t.error);
    t.onabort = () => rej(t.error);
  });
}

export async function putBody(tabId, requestId, body) {
  try {
    const db = await openDb();
    await tx(db, 'readwrite', st => st.put({ body, storedAt: Date.now() }, tabId + '|' + requestId));
    db.close();
    return true;
  } catch { return false; }
}

export async function getBody(tabId, requestId) {
  try {
    const db = await openDb();
    const rec = await new Promise((res, rej) => {
      const rq = db.transaction(STORE).objectStore(STORE).get(tabId + '|' + requestId);
      rq.onsuccess = () => res(rq.result || null);
      rq.onerror = () => rej(rq.error);
    });
    db.close();
    return rec ? rec.body : null;
  } catch { return null; }
}

export async function clearTab(tabId) {
  try {
    const db = await openDb();
    const keys = await new Promise((res, rej) => {
      const rq = db.transaction(STORE).objectStore(STORE).getAllKeys();
      rq.onsuccess = () => res(rq.result || []);
      rq.onerror = () => rej(rq.error);
    });
    const mine = keys.filter(k => String(k).startsWith(tabId + '|'));
    await tx(db, 'readwrite', st => { for (const k of mine) st.delete(k); });
    db.close();
    return mine.length;
  } catch { return 0; }
}
