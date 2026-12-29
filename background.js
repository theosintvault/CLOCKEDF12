// CLOCKEDF12 background service worker.
// Owns the chrome.debugger session, CDP network capture, page inspection
// dispatch, the analysis pipeline, and all pivot execution. The side panel
// is a view layer only.

import * as X from './js/extract.js';
import { normalizeTarget, classifyFinding, corroborate, linkRecordSiblings } from './js/classify.js';
import { explainFinding, quickInsight } from './js/explain.js';
import { runPivot, pivotDomain, pivotIp, resetPivotBudget, pivotBudgetExhausted, registrableDomain, defaultSearched, assessRelationship } from './js/pivots.js';
import { inspectPage } from './js/pageInspect.js';
import { rankFinding } from './js/rank.js';
import * as EVIDENCE from './js/evidence.js';

const CDP_VERSION = '1.3';
const MAX_BODIES = 400;
const MAX_BODY_CHARS = 400000;
const MAX_FINDINGS_PER_CATEGORY = 2000;
const BODY_PREVIEW_CHARS = 50000; // full bodies live in IndexedDB, previews in memory

// Capture settle policy. A scan starts with one click and finishes itself.
// The lifecycle runs one authoritative state machine: IDLE > ATTACHING >
// CAPTURING > SETTLING > PROCESSING > COMPLETED (or
// COMPLETED_WITH_LIMITATIONS), with STOPPED_BY_USER and FAILED as terminal
// alternatives. Capture observes for at least MIN_CAPTURE_MS, then finishes
// once the network has been quiet for IDLE_SETTLE_MS measured after the
// initial page load completes. MAX_CAPTURE_MS is a hard ceiling so pages
// that poll or hold connections open can never trap the scan in capture
// forever. Run Longer moves the ceiling once, by a bounded amount. The
// ceiling lives in a persisted deadline plus a chrome.alarms backstop, so a
// service-worker restart cannot strand a scan in capture. Finalization has
// its own bounded deadline for pending response-body retrieval and
// processing, so an unfinished request cannot hold the scan open either.
const IDLE_SETTLE_MS = 10000;
const MIN_CAPTURE_MS = 8000;
const MAX_CAPTURE_MS = 60000;
const PROCESSING_DEADLINE_MS = 120000;
// Attaching is bounded too: a page that never accepts the debugger fails the
// scan with a reason instead of sitting in Attaching until the user guesses.
const ATTACH_DEADLINE_MS = 30000;
// Run Longer moves the hard deadline once, by a bounded amount. Repeated
// clicks cannot stretch a scan indefinitely.
const EXTEND_CAPTURE_MS = 60000;
const MAX_EXTENSIONS = 1;

// Session state, one per monitored tab.
const sessions = new Map();

function newSession(tabId, targetsRaw, reload) {
  return {
    tabId,
    targets: (targetsRaw || []).map(normalizeTarget).filter(Boolean),
    reload,
    status: 'attaching',       // attaching|capturing|settling|processing|pivoting|completed|completed_with_limitations|failed|stopped_by_user
    scanId: (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID()
      : 'scan-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10),
    startedAt: null,
    stoppedAt: null,
    captureStart: 0,          // ms epoch when capturing began
    loadCompleteAt: 0,        // ms epoch when the initial page load finished
    lastNetActivity: 0,       // ms epoch of last meaningful request/response event
    excludedNetIds: new Set(), // requestIds of persistent/background traffic excluded from idle timing (evidence still kept)
    deadlineAt: 0,            // ms epoch hard capture deadline; moves with Run Longer
    extensionsUsed: 0,        // bounded Run Longer extensions consumed
    followUp: false,          // true when this scan is a deliberate longer follow-up
    settleTimer: null,        // interval handle for idle detection
    autoFinishReason: null,   // why capture ended, when it ended itself
    stopRequested: null,      // 'analyze' | 'discard' once the user stops
    processingDeadlineAt: 0,  // ms epoch hard deadline for the processing phase
    progress: null,           // { phase, done, total } during analysis/pivots
    requests: new Map(),      // requestId -> record
    websockets: [],
    consoleLog: [],
    pageData: null,
    cookies: [],
    findings: [],
    fieldIndex: [],           // every scalar JSON field, indexed for search
    sourcemaps: [],           // source map records per script
    sourcemapIndex: [],       // original source contents, for search
    configRecords: [],        // robots.txt / sitemap.xml / manifest bodies
    mutations: [],            // DOM changes observed while monitoring
    interactions: [],         // clicks and form submissions observed
    observerScriptId: null,
    coverage: {
      debuggerAttached: false,
      debuggerError: null,
      bodiesCaptured: 0,
      bodiesFailed: 0,
      bodyFailures: [],
      bodiesSkippedCap: 0,
      bodiesSkippedType: 0,
      bodiesTruncated: 0,
      bodySkippedList: [],
      bodiesRecoveredAtFinalization: 0,
      pendingBodiesUnretrieved: 0,
      processingTimedOut: false,
      findingsExcluded: 0,
      findingsExcludedSample: [],
      occurrenceCap: 0,
      pageInspected: false,
      pageErrors: [],
      framesInaccessible: 0,
      cookiesRead: 0,
      cookieError: null,
      pivotRequestsUsed: 0,
      pivotBudgetHit: false,
      redirectedHistory: 0,
      fieldsIndexed: 0,
      fieldsIndexSkipped: 0,
      imagesChecked: 0,
      imagesWithMetadata: 0,
      sourcemapsFound: 0,
      sourcemapsRecovered: 0,
      sourcemapsFailed: 0,
      configChecked: 0,
      configFailed: [],
      mutationsRecorded: 0,
      mutationsDropped: 0,
      interactionsRecorded: 0,
      observerInstalled: false,
      observerError: null
    },
    errors: [],
    detachReason: null
  };
}

function sessionFor(tabId) { return sessions.get(tabId) || null; }

async function persist(tabId) {
  const s = sessionFor(tabId);
  if (!s) return;
  const lite = {
    tabId: s.tabId, targets: s.targets, status: s.status, scanId: s.scanId,
    startedAt: s.startedAt, stoppedAt: s.stoppedAt,
    findings: s.findings.slice(0, 6000), coverage: s.coverage, errors: s.errors,
    requestCount: s.requests.size, websocketCount: s.websockets.length,
    consoleCount: s.consoleLog.length,
    requestsLite: [...s.requests.values()].slice(0, 2000).map(r => ({
      requestId: r.requestId, url: r.url, method: r.method, type: r.type,
      status: r.response?.status ?? null, hasBody: !!r.body, bodyStored: !!r.bodyStored
    })),
    pageData: s.pageData, detachReason: s.detachReason,
    progress: s.progress, autoFinishReason: s.autoFinishReason, stopRequested: s.stopRequested,
    captureStart: s.captureStart, lastNetActivity: s.lastNetActivity,
    deadlineAt: s.deadlineAt, extensionsUsed: s.extensionsUsed, followUp: s.followUp,
    processingDeadlineAt: s.processingDeadlineAt
  };
  try { await chrome.storage.local.set({ ['session_' + tabId]: lite }); } catch { /* quota */ }
}

// ---------------------------------------------------------------------------
// Debugger lifecycle
// ---------------------------------------------------------------------------

async function attachDebugger(s) {
  try {
    const tab = await chrome.tabs.get(s.tabId);
    if (isBlockedPageUrl(tab.url)) {
      s.coverage.debuggerError = BLOCKED_PAGE_MESSAGE;
      s.status = 'failed';
      s.errors.push(BLOCKED_PAGE_MESSAGE);
      return false;
    }
    await chrome.debugger.attach({ tabId: s.tabId }, CDP_VERSION);
    s.coverage.debuggerAttached = true;
  } catch (e) {
    const msg = String(e.message || e);
    s.coverage.debuggerError = msg.includes('Another debugger')
      ? 'Another debugger (usually open DevTools) is attached to this tab. Close DevTools and start the scan again.'
      : msg.includes('Cannot access a chrome-extension:// URL of different extension')
        ? 'Chrome blocked access because the selected tab is showing a page owned by another extension. Open a normal website and start the scan again.'
        : msg;
    s.status = 'failed';
    s.errors.push(s.coverage.debuggerError);
    return false;
  }
  try {
    await sendCdp(s.tabId, 'Network.enable', { maxTotalBufferSize: 50000000, maxResourceBufferSize: 5000000 });
    await sendCdp(s.tabId, 'Page.enable').catch(() => {});
    await sendCdp(s.tabId, 'Network.setCacheDisabled', { cacheDisabled: true }).catch(() => {});
    await sendCdp(s.tabId, 'Runtime.enable').catch(() => {});
    await sendCdp(s.tabId, 'Log.enable').catch(() => {});
    return true;
  } catch (e) {
    s.errors.push('CDP setup failed: ' + String(e.message || e));
    s.status = 'failed';
    return false;
  }
}

function sendCdp(tabId, method, params = {}) {
  return chrome.debugger.sendCommand({ tabId }, method, params);
}

async function detachDebugger(s, reason) {
  s.detachReason = reason || null;
  try { await chrome.debugger.detach({ tabId: s.tabId }); } catch { /* already detached */ }
}

chrome.debugger.onDetach.addListener((source, reason) => {
  const s = sessionFor(source.tabId);
  if (!s || (s.status !== 'capturing' && s.status !== 'settling')) return;
  if (s.settleTimer) { clearInterval(s.settleTimer); s.settleTimer = null; }
  s.stoppedAt = new Date().toISOString();
  s.status = 'processing';
  s.detachReason = reason === 'canceled_by_user' ? 'Debugger detached (Chrome infobar or DevTools took over). The evidence collected up to that point was analyzed.' : 'Debugger detached: ' + reason + '. The evidence collected up to that point was analyzed.';
  s.errors.push(s.detachReason);
  (async () => { await harvestObserver(s); correlateInteractions(s); await runAnalysis(s); })().finally(() => persist(s.tabId));
});

// ---------------------------------------------------------------------------
// CDP event intake
// ---------------------------------------------------------------------------

chrome.debugger.onEvent.addListener((source, method, params) => {
  const s = sessionFor(source.tabId);
  if (!s || (s.status !== 'capturing' && s.status !== 'settling')) return;

  // The initial page load gates the quiet period: idle time only counts once
  // the load event has fired, so a slow first paint cannot look like silence.
  if (method === 'Page.loadEventFired') {
    s.loadCompleteAt = Date.now();
  }

  // Meaningful network activity drives idle detection. Persistent channels
  // (WebSocket, media streams, server-sent events), tracking beacons,
  // analytics telemetry, and browser-internal requests are recorded as
  // evidence but do not count toward quiet time: routine background traffic
  // must not pin the scan in capture mode forever. Ordinary application
  // traffic (XHR, fetch, documents, scripts) still counts as activity, so a
  // genuinely busy page runs to the hard ceiling instead of finishing early.
  if (method === 'Network.requestWillBeSent') {
    const t = params.type || '';
    const u = params.request && params.request.url || '';
    if (t === 'WebSocket' || t === 'Media' || t === 'Ping' || t === 'Eventsource'
        || !/^https?:/i.test(u) || X.classifyHost(u) === 'analytics'
        || /\/(collect|beacon|telemetry|track|analytics|rum|events?|pixel)(\/|$|\?|\.)/i.test(u)) {
      s.excludedNetIds.add(params.requestId);
    } else if (s.status === 'settling') {
      // Meaningful work resumed: the quiet clock starts over.
      s.status = 'capturing';
      notify(s, { type: 'state' });
    }
  }
  if (method === 'Network.requestWillBeSent' || method === 'Network.loadingFinished' || method === 'Network.responseReceived') {
    if (!s.excludedNetIds.has(params.requestId)) {
      s.lastNetActivity = Date.now();
      if (s.status === 'settling') { s.status = 'capturing'; notify(s, { type: 'state' }); }
    }
    s.eventBurst = (s.eventBurst || 0) + 1;
    if (s.eventBurst % 15 === 0) notifyThrottled(s, { type: 'progress' });
  }

  switch (method) {
    case 'Network.requestWillBeSent': {
      const r = {
        requestId: params.requestId,
        url: params.request.url,
        method: params.request.method,
        type: params.type || 'Other',
        requestHeaders: params.request.headers || {},
        postData: params.request.postData || null,
        initiator: params.initiator || null,
        timestamp: params.timestamp,
        wallTime: params.wallTime,
        frameId: params.frameId,
        redirects: [],
        response: null,
        body: null,
        bodyCaptured: false,
        bodyError: null,
        finishedAt: null,
        encodedDataLength: 0
      };
      const prev = s.requests.get(params.requestId);
      if (prev && prev.url !== r.url) { prev.redirects.push(params.redirectResponse || {}); s.coverage.redirectedHistory++; }
      s.requests.set(params.requestId, r);
      break;
    }
    case 'Network.responseReceived': {
      const r = s.requests.get(params.requestId);
      if (r) {
        r.response = {
          status: params.response.status,
          statusText: params.response.statusText,
          headers: params.response.headers || {},
          mimeType: params.response.mimeType,
          remoteIPAddress: params.response.remoteIPAddress || null,
          remotePort: params.response.remotePort || null,
          fromCache: params.response.fromDiskCache || params.response.fromServiceWorker || false
        };
      }
      break;
    }
    case 'Network.loadingFinished': {
      const r = s.requests.get(params.requestId);
      if (!r) break;
      r.finishedAt = params.timestamp;
      r.encodedDataLength = params.encodedDataLength || 0;
      captureBody(s, r);
      break;
    }
    case 'Network.loadingFailed': {
      const r = s.requests.get(params.requestId);
      if (r) r.loadError = params.errorText || 'load failed';
      break;
    }
    case 'Network.webSocketCreated': {
      s.websockets.push({ requestId: params.requestId, url: params.url, created: params.timestamp, frames: [] });
      break;
    }
    case 'Runtime.consoleAPICalled': {
      if (s.consoleLog.length < 100) {
        s.consoleLog.push({
          kind: 'console',
          level: params.type,
          text: (params.args || []).map(a => a.value ?? a.description ?? a.type).join(' ').slice(0, 500),
          time: params.timestamp
        });
      } else s.coverage.consoleDropped = (s.coverage.consoleDropped || 0) + 1;
      break;
    }
    case 'Log.entryAdded': {
      if (s.consoleLog.length < 100) {
        const e = params.entry || {};
        s.consoleLog.push({ kind: 'log', level: e.level, text: String(e.text || '').slice(0, 500), url: e.url || null, time: e.timestamp });
      } else s.coverage.consoleDropped = (s.coverage.consoleDropped || 0) + 1;
      break;
    }
    case 'Network.webSocketFrameSent':
    case 'Network.webSocketFrameReceived': {
      const ws = s.websockets.find(w => w.requestId === params.requestId);
      if (ws && ws.frames.length < 100) {
        ws.frames.push({
          direction: method.endsWith('Sent') ? 'sent' : 'received',
          opcode: params.response.opcode,
          data: (params.response.payloadData || '').slice(0, 2000),
          time: params.timestamp
        });
      }
      break;
    }
  }
});

async function captureBody(s, r) {
  // The cap check must reserve its slot synchronously: loadingFinished events
  // arrive in bursts and the async body read below would otherwise let far
  // more than MAX_BODIES through before the counters catch up.
  s.bodySlots = (s.bodySlots || 0) + 1;
  if (s.bodySlots > MAX_BODIES) {
    s.coverage.bodiesSkippedCap++;
    r.bodySkippedReason = 'capture-cap';
    if (s.coverage.bodySkippedList.length < 30) {
      s.coverage.bodySkippedList.push({ url: r.url, reason: 'Skipped by the bounded capture policy after the body slot budget was spent. The request record (URL, method, status, headers) is preserved; the body was not stored.' });
    }
    return;
  }
  const mime = r.response?.mimeType || '';
  // Images: capture bounded bytes and parse real metadata (EXIF/PNG text).
  if (/^image\//i.test(mime) || r.type === 'Image') {
    try {
      const res = await sendCdp(s.tabId, 'Network.getResponseBody', { requestId: r.requestId });
      let bin = res.body || '';
      if (res.base64Encoded) { try { bin = atob(bin); } catch { /* keep raw */ } }
      // Some Chrome builds return an empty body for images through the
      // debugger. When that happens we retrieve the image bytes once more,
      // without credentials, and record that we did so.
      if (bin.length < 16) {
        try {
          const again = await fetch(r.url, { credentials: 'omit' });
          if (again.ok) {
            const buf = new Uint8Array(await again.arrayBuffer());
            const take = Math.min(buf.length, 262144);
            let s2 = '';
            for (let i = 0; i < take; i++) s2 += String.fromCharCode(buf[i]);
            bin = s2;
            r.imageRefetched = true;
          }
        } catch { /* keep whatever the debugger gave us */ }
      }
      bin = bin.slice(0, 262144);
      r.imageMeta = X.parseImageMetadata(bin);
      s.coverage.imagesChecked++;
      s.coverage.bodiesCaptured++;
      if ((r.imageMeta.fields && r.imageMeta.fields.length) || r.imageMeta.gps) s.coverage.imagesWithMetadata++;
    } catch (e) {
      r.bodyError = String(e.message || e);
      s.coverage.bodiesFailed++;
      if (s.coverage.bodyFailures.length < 30) s.coverage.bodyFailures.push({ url: r.url, reason: r.bodyError });
    }
    return;
  }
  const interesting = /json|javascript|text|xml|html|x-www-formurlencoded|graphql|ecmascript/i.test(mime) || r.type === 'XHR' || r.type === 'Fetch' || r.type === 'Script' || r.type === 'Document';
  if (!interesting) { r.bodySkippedReason = 'content-type'; s.coverage.bodiesSkippedType++; return; }
  try {
    const res = await sendCdp(s.tabId, 'Network.getResponseBody', { requestId: r.requestId });
    let body = res.body || '';
    if (res.base64Encoded) {
      try { body = atob(body); } catch { /* keep raw */ }
    }
    // Full body goes to the IndexedDB evidence store; the in-memory session
    // keeps a bounded preview. The viewer fetches the full body on demand.
    if (body.length > BODY_PREVIEW_CHARS) {
      r.bodyTruncated = body.length > MAX_BODY_CHARS;
      await EVIDENCE.putBody(s.tabId, r.requestId, body.slice(0, MAX_BODY_CHARS));
      r.bodyStored = true;
      r.body = body.slice(0, BODY_PREVIEW_CHARS);
      r.bodyPreview = true;
    } else {
      r.body = body;
    }
    r.bodyChars = body.length;
    r.bodyCaptured = true;
    s.coverage.bodiesCaptured++;
    if (r.bodyTruncated) s.coverage.bodiesTruncated++;
    notify(s, { type: 'progress' });
  } catch (e) {
    r.bodyError = String(e.message || e);
    s.coverage.bodiesFailed++;
    if (s.coverage.bodyFailures.length < 30) {
      s.coverage.bodyFailures.push({ url: r.url, reason: r.bodyError });
    }
  }
}

// ---------------------------------------------------------------------------
// Scan control
// ---------------------------------------------------------------------------

const BLOCKED_PAGE_MESSAGE = 'Chrome blocks extensions from inspecting browser pages, extension pages, and non-web URLs. Open a normal website in this tab and start the scan again.';

function isBlockedPageUrl(url) {
  return !/^https?:\/\//i.test(String(url || ''));
}

async function startScan(tabId, targetsRaw, reload, opts = {}) {
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return { ok: false, error: 'The selected tab is no longer available. Select a website tab and start the scan again.' };
  }
  if (isBlockedPageUrl(tab.pendingUrl || tab.url)) {
    return { ok: false, error: BLOCKED_PAGE_MESSAGE };
  }

  stopSessionCleanup(tabId);
  await EVIDENCE.clearTab(tabId);
  const s = newSession(tabId, targetsRaw, reload);
  sessions.set(tabId, s);
  resetPivotBudget();
  X.resetFindingIds();

  // Backstop alarm from the very start: even if the worker is suspended while
  // attaching, the session can never sit in a non-terminal state forever.
  s.deadlineAt = Date.now() + ATTACH_DEADLINE_MS + MAX_CAPTURE_MS + (opts.longer ? EXTEND_CAPTURE_MS : 0);
  scheduleDeadlineAlarm(s);

  // The attach itself is bounded. chrome.debugger.attach can stall on a page
  // that never answers; without a race the scan would wait on it forever.
  const attached = await Promise.race([
    attachDebugger(s),
    new Promise(resolve => setTimeout(() => resolve('__attach_timeout__'), ATTACH_DEADLINE_MS))
  ]);
  if (attached === '__attach_timeout__') {
    s.status = 'failed';
    s.coverage.debuggerError = `The debugger did not attach within ${Math.round(ATTACH_DEADLINE_MS / 1000)} seconds. The page did not accept observation; nothing was captured. Start the scan again, or reload the tab first.`;
    s.errors.push(s.coverage.debuggerError);
    try { await chrome.debugger.detach({ tabId }); } catch { /* never attached */ }
    await persist(tabId);
    notify(s, { type: 'state' });
    return { ok: false, error: s.coverage.debuggerError };
  }
  if (!attached) { await persist(tabId); notify(s, { type: 'state' }); return { ok: false, error: s.coverage.debuggerError }; }

  s.status = 'capturing';
  s.startedAt = new Date().toISOString();
  s.captureStart = Date.now();
  s.lastNetActivity = Date.now();
  s.followUp = !!opts.longer;
  s.deadlineAt = s.captureStart + MAX_CAPTURE_MS + (opts.longer ? EXTEND_CAPTURE_MS : 0);
  notify(s, { type: 'state' });
  watchSettle(s);
  scheduleDeadlineAlarm(s);

  // Install the page observer (DOM changes + user interactions) so it
  // survives the optional reload. Registered per-tab origin, removed at stop.
  try {
    const tab = await chrome.tabs.get(tabId);
    if (isBlockedPageUrl(tab.pendingUrl || tab.url)) {
      s.coverage.observerError = BLOCKED_PAGE_MESSAGE;
      await persist(tabId);
      return { ok: true };
    }
    const u = new URL(tab.url);
    const scriptId = 'cf12-watch-' + tabId;
    await chrome.scripting.unregisterContentScripts({ ids: [scriptId] }).catch(() => {});
    await chrome.scripting.registerContentScripts([{
      id: scriptId,
      matches: [u.origin + '/*'],
      js: ['js/observer.js'],
      world: 'MAIN',
      runAt: 'document_start'
    }]);
    s.observerScriptId = scriptId;
    s.coverage.observerInstalled = true;
  } catch (e) {
    s.coverage.observerError = 'DOM change and interaction observation unavailable: ' + String(e.message || e);
  }

  if (reload) {
    try { await chrome.tabs.reload(tabId, { bypassCache: true }); }
    catch (e) { s.errors.push('Reload failed: ' + String(e.message || e)); }
  }
  await persist(tabId);
  return { ok: true };
}

// Harvest the observer's records and remove the injected watcher.
async function harvestObserver(s) {
  if (s.observerScriptId) {
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: s.tabId },
        func: () => {
          const w = window.__cf12Watch;
          if (!w) return null;
          const out = {
            mutations: w.mutations || [], interactions: w.interactions || [],
            dropped: w.dropped || 0, idropped: w.idropped || 0, observerError: w.observerError || null
          };
          try { delete window.__cf12Watch; } catch { window.__cf12Watch = undefined; }
          return out;
        },
        world: 'MAIN'
      });
      const data = results?.[0]?.result;
      if (data) {
        s.mutations = data.mutations;
        s.interactions = data.interactions;
        s.coverage.mutationsRecorded = data.mutations.length;
        s.coverage.mutationsDropped = data.dropped;
        s.coverage.interactionsRecorded = data.interactions.length + (data.idropped || 0);
        if (data.observerError) s.coverage.observerError = data.observerError;
      } else if (s.coverage.observerInstalled) {
        s.coverage.observerError = 'The page observer left no readable record (possible navigation or script restriction).';
      }
    } catch (e) {
      s.coverage.observerError = 'Observer harvest failed: ' + String(e.message || e);
    }
    try { await chrome.scripting.unregisterContentScripts({ ids: [s.observerScriptId] }); } catch { /* gone */ }
    s.observerScriptId = null;
  }
}

// Associate observed clicks/submissions with requests that followed within a
// few seconds. Timing proximity is recorded as a hint, never as causation.
function correlateInteractions(s) {
  if (!s.interactions.length) return;
  for (const r of s.requests.values()) {
    const t = (r.wallTime || 0) * 1000;
    if (!t) continue;
    let best = null;
    for (const ix of s.interactions) {
      const gap = t - ix.time;
      if (gap >= 0 && gap <= 4000 && (!best || gap < best.gapMs)) best = { ...ix, gapMs: Math.round(gap) };
    }
    if (best) r.precededBy = best;
  }
}

// MV3 backstop. The 1s interval does the fine-grained settle work while the
// worker is alive, but Chrome can suspend and restart service workers. The
// alarm carries the deadline across a suspension, and startup recovery below
// rebuilds any session that was mid-capture when the worker went away.
function scheduleDeadlineAlarm(s) {
  try { chrome.alarms.create('cf12-deadline-' + s.tabId, { when: s.deadlineAt + 2000 }); } catch { /* alarms unavailable */ }
}
function clearDeadlineAlarm(tabId) {
  try { chrome.alarms.clear('cf12-deadline-' + tabId); } catch { /* ignore */ }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  const m = /^cf12-deadline-(\d+)$/.exec((alarm && alarm.name) || '');
  if (!m) return;
  const tabId = Number(m[1]);
  const s = sessionFor(tabId);
  if (!s) { resumeCapturingSessions(); return; }
  // Every non-terminal state has a terminal path. The scan always ends itself.
  if (s.status === 'capturing' || s.status === 'settling') {
    finishCapture(s, `Maximum scan window reached (${Math.round((s.deadlineAt - s.captureStart) / 1000)}s). The page was still producing network activity; everything captured up to this point was analyzed.`, 'auto');
  } else if (s.status === 'attaching' && Date.now() >= s.deadlineAt - MAX_CAPTURE_MS) {
    // The provisional deadline set at start covers the attach window too.
    s.status = 'failed';
    s.errors.push('The scan never reached the capture phase and hit its deadline. Nothing was captured. Start the scan again.');
    persist(s.tabId).finally(() => notify(s, { type: 'state' }));
  } else if ((s.status === 'processing' || s.status === 'pivoting')
             && s.processingDeadlineAt && Date.now() >= s.processingDeadlineAt) {
    s.coverage.processingTimedOut = true;
    s.errors.push(`Processing exceeded its ${Math.round(PROCESSING_DEADLINE_MS / 1000)}s deadline while the browser had the extension suspended. Everything processed up to that point was kept.`);
    s.status = 'completed_with_limitations';
    persist(s.tabId).finally(() => notify(s, { type: 'state' }));
  }
});

async function resumeCapturingSessions() {
  let all;
  try { all = await chrome.storage.local.get(null); } catch { return; }
  for (const [key, stored] of Object.entries(all || {})) {
    if (!key.startsWith('session_') || !stored) continue;
    const NON_TERMINAL = ['attaching', 'capturing', 'settling', 'processing', 'pivoting'];
    if (!NON_TERMINAL.includes(stored.status)) continue;
    const tabId = typeof stored.tabId === 'number' ? stored.tabId : Number(key.slice(8));
    if (!tabId || sessions.has(tabId)) continue;

    // A scan interrupted before capture began collected nothing; the honest
    // end state is a failure with a reason, not a silent reset.
    if (stored.status === 'attaching') {
      const s = newSession(tabId, stored.targets || [], false);
      s.status = 'failed';
      s.startedAt = stored.startedAt || null;
      s.errors.push('The browser restarted the extension before capture could begin. Nothing was collected. Start the scan again.');
      sessions.set(tabId, s);
      await persist(tabId);
      continue;
    }

    const s = newSession(tabId, stored.targets || [], false);
    s.scanId = stored.scanId || s.scanId;
    const resumeProcessing = stored.status === 'processing' || stored.status === 'pivoting';
    s.status = resumeProcessing ? 'processing' : 'capturing';
    s.startedAt = stored.startedAt || null;
    s.captureStart = stored.captureStart || Date.now();
    s.lastNetActivity = stored.lastNetActivity || Date.now();
    s.extensionsUsed = stored.extensionsUsed || 0;
    s.followUp = !!stored.followUp;
    s.deadlineAt = stored.deadlineAt || (s.captureStart + MAX_CAPTURE_MS);
    // Rebuild the request index from the persisted summary so analysis still
    // has the full record; bodies survive in the evidence store.
    for (const rl of stored.requestsLite || []) {
      s.requests.set(rl.requestId, {
        requestId: rl.requestId, url: rl.url, method: rl.method, type: rl.type,
        requestHeaders: {}, postData: null, initiator: null, timestamp: null, wallTime: null,
        frameId: null, redirects: [],
        response: rl.status != null ? { status: rl.status, statusText: '', headers: {}, mimeType: '', remoteIPAddress: null, remotePort: null, fromCache: false } : null,
        body: null, bodyCaptured: false, bodyStored: !!rl.bodyStored, bodyError: null,
        finishedAt: null, encodedDataLength: 0
      });
    }
    sessions.set(tabId, s);

    if (resumeProcessing) {
      // Restarted mid-processing: rerun the bounded finalization pipeline
      // against the rebuilt record instead of leaving the scan in Processing
      // forever. Captured bodies survive in the evidence store and are
      // hydrated back so analysis sees what the original run saw.
      s.errors.push('The browser restarted the extension while results were being processed. Processing resumed from the persisted record and finished under a fresh deadline; captured evidence is preserved.');
      s.processingDeadlineAt = Date.now() + PROCESSING_DEADLINE_MS + 5000;
      await hydrateStoredBodies(s);
      scheduleDeadlineAlarm(s);
      await persist(tabId);
      runFinalization(s);
      continue;
    }

    s.errors.push('The browser restarted the extension mid-scan. Capture resumed from the persisted session record and finished on the original deadline; everything collected before the restart is preserved.');
    watchSettle(s);
    if (Date.now() < s.deadlineAt) scheduleDeadlineAlarm(s);
  }
}

// Rebuilt sessions hold body references, not bodies. Pull the full captured
// bodies back out of the evidence store so a resumed analysis works on the
// same material the interrupted run collected.
async function hydrateStoredBodies(s) {
  let hydrated = 0;
  for (const r of s.requests.values()) {
    if (!r.bodyStored || r.body) continue;
    if (hydrated >= 400) break;
    try {
      const body = await EVIDENCE.getBody(s.tabId, r.requestId);
      if (body) {
        r.bodyChars = body.length;
        if (body.length > BODY_PREVIEW_CHARS) { r.body = body.slice(0, BODY_PREVIEW_CHARS); r.bodyPreview = true; }
        else r.body = body;
        r.bodyCaptured = true;
        hydrated++;
      }
    } catch { /* evidence entry gone; the record still shows it was stored */ }
  }
}
resumeCapturingSessions();
chrome.runtime.onStartup.addListener(resumeCapturingSessions);

// Run Longer: one bounded extension of the active capture. If the scan
// already finished, the panel starts a separate longer follow-up instead;
// a completed capture is never reopened.
async function extendScan(tabId) {
  const s = sessionFor(tabId);
  if (!s || (s.status !== 'capturing' && s.status !== 'settling')) return { ok: false, error: 'No active capture to extend.' };
  if (s.extensionsUsed >= MAX_EXTENSIONS) return { ok: false, error: 'This scan has already been extended once.' };
  s.extensionsUsed++;
  s.deadlineAt += EXTEND_CAPTURE_MS;
  scheduleDeadlineAlarm(s);
  await persist(tabId);
  notify(s, { type: 'state' });
  return { ok: true, extensionsUsed: s.extensionsUsed };
}

// Idle watcher: drives the CAPTURING > SETTLING > PROCESSING transitions.
// Runs while status is 'capturing' or 'settling'; a user stop cancels it.
function watchSettle(s) {
  if (s.settleTimer) clearInterval(s.settleTimer);
  s.settleTimer = setInterval(() => {
    if (s.status !== 'capturing' && s.status !== 'settling') { clearInterval(s.settleTimer); s.settleTimer = null; return; }
    const now = Date.now();
    const elapsed = now - s.captureStart;
    // Quiet time starts from the later of the last meaningful request and
    // the end of the initial page load. If no reload was requested there is
    // no load to wait for; if the load event never arrives (unusual pages),
    // the minimum window stands in so a missing event cannot pin the scan.
    const loadSettled = !s.reload || s.loadCompleteAt || elapsed >= MIN_CAPTURE_MS + IDLE_SETTLE_MS;
    const idleFrom = Math.max(s.lastNetActivity, s.loadCompleteAt || 0);
    const idle = now - idleFrom;
    if (now >= s.deadlineAt) {
      finishCapture(s, `Maximum scan window reached (${Math.round((s.deadlineAt - s.captureStart) / 1000)}s). The page was still producing network activity; everything captured up to this point was analyzed.`, 'auto');
    } else if (elapsed >= MIN_CAPTURE_MS && loadSettled && idle >= IDLE_SETTLE_MS) {
      finishCapture(s, 'Network activity settled after the page finished loading.', 'auto');
    } else if (elapsed >= MIN_CAPTURE_MS && loadSettled && s.status === 'capturing') {
      // Minimum window satisfied and the page is quiet: the scan is now
      // settling, waiting out the quiet period. New meaningful activity
      // moves it back to capturing (see the CDP intake).
      s.status = 'settling';
      notify(s, { type: 'state' });
    }
  }, 1000);
}

// Shared finalization routine. Both automatic completion (settle or max
// window) and a manual early stop come through here, so findings processing
// is identical no matter how capture ends. The status guard plus the
// finalized flag make double finalization impossible, even if the settle
// timer, the alarm backstop, and a user stop race each other.
// mode 'auto': analysis runs and the final status is complete/limitations.
// mode 'analyze': user stopped early; collected evidence is still analyzed,
//   final status is 'stopped_by_user' (a user stop is not a failure).
// mode 'discard': user stopped and declined analysis; evidence stays raw.
async function finishCapture(s, reason, mode) {
  if (s.status !== 'capturing' && s.status !== 'settling') return;
  if (s.finalized) return;
  s.finalized = true;
  if (s.settleTimer) { clearInterval(s.settleTimer); s.settleTimer = null; }
  clearDeadlineAlarm(s.tabId);
  s.stoppedAt = new Date().toISOString();
  if (mode === 'discard') {
    s.status = 'stopped_by_user';
    s.stopRequested = 'discard';
    await detachDebugger(s, reason || 'Stopped by user. Collected evidence was not analyzed.');
    await persist(s.tabId);
    notify(s, { type: 'state' });
    return;
  }
  s.stopRequested = mode === 'analyze' ? 'analyze' : null;
  s.autoFinishReason = mode === 'auto' ? reason : null;
  s.status = 'processing';
  s.processingDeadlineAt = Date.now() + PROCESSING_DEADLINE_MS + 5000;
  notify(s, { type: 'state' });
  // Persist the transition so a service-worker suspension mid-processing can
  // be recovered and still reaches a terminal state on the original bound.
  await persist(s.tabId);
  // Finalization runs under its own bounded deadline: pending response-body
  // retrieval and processing can never hold a scan open indefinitely.
  await runFinalization(s);
  await detachDebugger(s, (mode === 'analyze' || s.stopRequested === 'analyze') ? 'Stopped by user. Collected evidence was analyzed.' : reason);
  if (mode === 'analyze' || s.stopRequested === 'analyze') {
    // A stop request that arrives during processing is honored at the same
    // point: the analysis just completed is kept, reported as stopped.
    s.status = 'stopped_by_user';
    // A user-stopped scan is reported as stopped with whatever coverage gaps
    // the record holds; it is never dressed up as a failure.
    s.detachReason = 'Stopped by user. Collected evidence was analyzed and is complete as far as the captured record goes.';
  }
  await persist(s.tabId);
  notify(s, { type: 'state' });
}

// The bounded finalization pipeline, shared by finishCapture and by restart
// recovery. Always leaves the session in a terminal state: either the
// pipeline finishes, or the deadline forces completed_with_limitations.
async function runFinalization(s) {
  const finalize = (async () => {
    await harvestObserver(s);
    correlateInteractions(s);
    await retrievePendingBodies(s, PROCESSING_DEADLINE_MS);
    await runAnalysis(s);
  })();
  let timedOut = false;
  await Promise.race([
    finalize,
    new Promise(resolve => setTimeout(resolve, PROCESSING_DEADLINE_MS + 5000)).then(() => { timedOut = !['completed', 'completed_with_limitations', 'failed', 'stopped_by_user'].includes(s.status); })
  ]);
  if (timedOut && (s.status === 'processing' || s.status === 'pivoting')) {
    s.coverage.processingTimedOut = true;
    s.errors.push(`Finalization exceeded the ${Math.round(PROCESSING_DEADLINE_MS / 1000)}s processing deadline. Everything processed up to that point was kept; anything still pending is recorded as a coverage limitation.`);
    s.status = 'completed_with_limitations';
  }
  await persist(s.tabId);
  notify(s, { type: 'state' });
}

// Some requests are still in flight when the collection window closes. While
// the debugger is still attached, give them one bounded chance to deliver
// their bodies so the record is as complete as the browser allows. The
// attempt is capped in count and time; whatever does not answer in time is
// disclosed as a coverage limitation, never silently dropped.
async function retrievePendingBodies(s, budgetMs) {
  // A session rebuilt after a browser restart has no debugger attached; there
  // is nothing to retrieve through, and attempts would only log false failures.
  if (!s.coverage.debuggerAttached) return;
  const deadline = Date.now() + Math.min(budgetMs, 45000);
  const interesting = (r) => {
    const mime = r.response?.mimeType || '';
    return /json|javascript|text|xml|html|x-www-formurlencoded|graphql|ecmascript/i.test(mime)
      || ['XHR', 'Fetch', 'Script', 'Document', 'Image'].includes(r.type);
  };
  const pending = [...s.requests.values()].filter(r =>
    r.response && !r.bodyCaptured && !r.bodyError && !r.bodySkippedReason && interesting(r)
  );
  if (!pending.length) return;
  let recovered = 0, attempted = 0;
  for (const r of pending) {
    if (attempted >= 40 || Date.now() >= deadline) break;
    attempted++;
    const before = s.coverage.bodiesCaptured;
    await captureBody(s, r).catch(() => {});
    if (s.coverage.bodiesCaptured > before) recovered++;
  }
  if (recovered) s.coverage.bodiesRecoveredAtFinalization = (s.coverage.bodiesRecoveredAtFinalization || 0) + recovered;
  const unretrieved = pending.length - recovered;
  if (unretrieved > 0) s.coverage.pendingBodiesUnretrieved = (s.coverage.pendingBodiesUnretrieved || 0) + unretrieved;
}

async function stopScan(tabId, mode = 'analyze') {
  const s = sessionFor(tabId);
  if (!s) return { ok: false, error: 'No active session for this tab.' };
  if (s.status === 'capturing' || s.status === 'settling') {
    await finishCapture(s, null, mode === 'discard' ? 'discard' : 'analyze');
  } else if (s.status === 'attaching') {
    // Nothing is being captured yet; cancel outright so the user is never
    // stuck waiting on a scan that has not started.
    s.finalized = true;
    clearDeadlineAlarm(tabId);
    s.stoppedAt = new Date().toISOString();
    s.status = 'stopped_by_user';
    s.detachReason = 'Stopped by user before capture began. Nothing was collected.';
    try { await chrome.debugger.detach({ tabId }); } catch { /* never attached */ }
    await persist(tabId);
    notify(s, { type: 'state' });
  } else if (s.status === 'processing' || s.status === 'pivoting') {
    // Capture already ended and analysis is running under its own deadline.
    // Record the stop; the finalization tail reports it as stopped by user.
    if (mode !== 'discard') s.stopRequested = 'analyze';
  }
  return { ok: true };
}

function stopSessionCleanup(tabId) {
  const old = sessions.get(tabId);
  if (old) {
    if (old.settleTimer) clearInterval(old.settleTimer);
    clearDeadlineAlarm(tabId);
    chrome.debugger.detach({ tabId }).catch(() => {});
    sessions.delete(tabId);
  }
}

// ---------------------------------------------------------------------------
// Analysis pipeline
// ---------------------------------------------------------------------------

function setProgress(s, phase, done, total) {
  s.progress = { phase, done, total };
  notifyThrottled(s, { type: 'progress' }, 250);
}

async function runAnalysis(s) {
  try {
    setProgress(s, 'page-inspection', 0, 1);
    // Page inspection via injected script (MAIN world for storage access)
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: s.tabId, allFrames: false },
        func: inspectPage,
        world: 'MAIN'
      });
      s.pageData = results?.[0]?.result || null;
      s.coverage.pageInspected = !!s.pageData;
    } catch (e) {
      s.coverage.pageErrors.push('Page inspection failed: ' + String(e.message || e));
    }

    // Cookies for the current URL
    try {
      const tab = await chrome.tabs.get(s.tabId);
      if (tab?.url) {
        s.cookies = await chrome.cookies.getAll({ url: tab.url });
        s.coverage.cookiesRead = s.cookies.length;
      }
    } catch (e) {
      s.coverage.cookieError = String(e.message || e);
    }

    // Standard public configuration resources (robots.txt, sitemap.xml,
    // web manifest). These are the only unrequested URLs the extension ever
    // fetches on its own: clearly identified, read-only, credential-free.
    if (s.pageData?.url) {
      await checkSiteConfigs(s, s.pageData.url, s.pageData.manifestUrl || null);
    }

    setProgress(s, 'findings', 0, s.requests.size || 1);
    buildFindings(s);
    setProgress(s, 'sourcemaps', 0, 1);
    await processSourceMaps(s);
    setProgress(s, 'classify', 0, s.findings.length || 1);
    classifyAll(s);
    explainAll(s);

    if (s.status === 'processing') {
      const pivotables = pickPivotFindings(s);
      if (pivotables.length) {
        s.status = 'pivoting';
        notify(s, { type: 'state' });
        let pivotDone = 0;
        // Bounded concurrency: three leads investigated at a time keeps the
        // investigation phase short without hammering public sources.
        const runOne = async (f) => {
          try {
            const results = await runPivot(f, s.findings, 0);
            // Traceability: every lookup records what was searched, when, and
            // which original finding triggered it. Defaults fill any lookup
            // that did not describe its own query.
            for (const r of results) {
              if (!r.searched) r.searched = defaultSearched(r, f);
              r.at = new Date().toISOString();
              r.triggeredBy = f.id;
            }
            // Every outcome stays on the record: successes with evidence,
            // successes with nothing relevant, failures, unsupported lookups,
            // and budget limits. Nothing is filtered away.
            f.pivots = results;
            // Local analysis (timestamp conversion, cross-record comparison)
            // is real evidence too; it just never leaves the machine.
            const usable = results.filter(r => r.outcome === 'findings' || r.outcome === 'analysis');
            f.pivotAssessment = assessPivotRelationship(f, s);
            // The badge requires both returned evidence and an identifiable
            // investigative relationship. A successful lookup that establishes
            // nothing does not earn the designation.
            f.pivotMarked = usable.length > 0 && (f.pivotAssessment.connection === 'confirmed' || f.pivotAssessment.connection === 'possible');
            f.pivotReason = f.pivotMarked
              ? `${f.pivotTrigger} Usable evidence came back from: ${usable.map(r => r.label).join(', ')}. ${f.pivotAssessment.basis}`
              : usable.length
                ? `${f.pivotTrigger} Lookups returned data but established no investigative relationship: ${f.pivotAssessment.basis} The designation was not assigned.`
                : `${f.pivotTrigger} No usable evidence came back; each source's outcome is recorded below.`;
          } catch (e) {
            f.pivots = [{ kind: 'lookup-failed', outcome: 'failed', label: 'Pivot execution', error: String(e.message || e), requiresManualReview: true, searched: 'the follow-up operation itself', at: new Date().toISOString(), triggeredBy: f.id }];
            f.pivotAssessment = { connection: 'incomplete', basis: 'The follow-up operation failed before any source answered.', uncertainty: 'Everything about this lead remains unverified.', siteRelationship: 'unknown' };
            f.pivotMarked = false;
          }
          pivotDone++;
          setProgress(s, 'pivot', pivotDone, pivotables.length);
        };
        for (let i = 0; i < pivotables.length; i += 3) {
          setProgress(s, 'pivot', pivotDone, pivotables.length);
          await Promise.all(pivotables.slice(i, i + 3).map(runOne));
        }
        // Second-level chains: domain found inside an IP's RDAP, etc.
        // Depth is enforced inside runPivot; we run one chained round.
        await runPivotChains(s);
        explainAll(s); // refresh explanations now that pivots exist
      }
      s.coverage.pivotRequestsUsed = undefined; // filled below via getter import
      s.coverage.pivotBudgetHit = pivotBudgetExhausted();
    }
    setProgress(s, 'rank', 0, 1);
    rankAll(s);
    s.progress = null;

    // Only the pipeline itself may set the terminal status here; a manual
    // stop or the processing deadline must never be overwritten.
    if (s.status === 'processing' || s.status === 'pivoting') {
      // Any recorded gap means the record is incomplete and must say so.
      const gaps = s.coverage.bodiesFailed > 0
        || s.coverage.pageErrors.length > 0
        || s.coverage.pivotBudgetHit
        || s.coverage.bodiesSkippedCap > 0
        || s.coverage.bodiesTruncated > 0
        || s.coverage.pendingBodiesUnretrieved > 0
        || s.coverage.processingTimedOut
        || /Maximum scan window/.test(s.autoFinishReason || '');
      s.status = gaps ? 'completed_with_limitations' : 'completed';
    }
  } catch (e) {
    s.status = 'failed';
    s.errors.push('Analysis failed: ' + String(e.message || e));
  }
  notify(s, { type: 'state' });
}

// --- FIX P: assessment context + chain gating ------------------------------

// Build the pure context the relationship assessment needs from a session.
// Kept separate so the assessment itself stays a pure, testable function.
function pivotCtx(s) {
  const observedIps = new Set();
  const observedIpCounts = new Map();
  const observedRegs = new Set();
  for (const r of s.requests.values()) {
    if (r.response?.remoteIPAddress) {
      const ip = String(r.response.remoteIPAddress).toLowerCase();
      observedIps.add(ip);
      observedIpCounts.set(ip, (observedIpCounts.get(ip) || 0) + 1);
    }
    try { observedRegs.add(registrableDomain(new URL(r.url).hostname)); } catch { /* non-http */ }
  }
  return { siteUrl: s.pageData?.url || '', targets: s.targets || [], observedIps, observedIpCounts, observedRegs };
}

// Assess what the follow-up evidence actually establishes about the
// relationship between this finding and the scanned page or the entered
// targets. Thin wrapper over the pure function in js/pivots.js.
function assessPivotRelationship(f, s) {
  return assessRelationship(f, pivotCtx(s));
}

async function runPivotChains(s) {
  // Chain round: pivot on names discovered from earlier pivot results
  // (cert names, reverse-DNS names) up to the shared request budget.
  // Gating: a chained name is only followed when it shares the registrable
  // domain with the scanned page, an entered target, or a host observed in
  // captured traffic. Arbitrary cert/PTR names are not chased: appearing in
  // the same log entry is not a connection.
  const siteHost = (() => { try { return new URL(s.pageData?.url || '').hostname.toLowerCase(); } catch { return ''; } })();
  const siteReg = registrableDomain(siteHost);
  const targetRegs = new Set((s.targets || [])
    .map(t => t.type === 'email' ? registrableDomain(t.norm.split('@')[1]) : registrableDomain(t.norm))
    .filter(x => x && x.includes('.')));
  const observedRegs = new Set();
  for (const r of s.requests.values()) {
    try { observedRegs.add(registrableDomain(new URL(r.url).hostname)); } catch { /* non-http */ }
  }
  const worthChasing = (name) => {
    const reg = registrableDomain(String(name).replace(/^\*\./, ''));
    return !!reg && (reg === siteReg || targetRegs.has(reg) || observedRegs.has(reg));
  };

  const chained = [];
  const provenance = new Map(); // name -> { finding, lookup }
  for (const f of s.findings) {
    for (const p of f.pivots || []) {
      const collect = (names, cap) => {
        for (const n of (names || []).slice(0, cap)) {
          if (!n || String(n).startsWith('*')) continue;
          const key = String(n).toLowerCase();
          if (chained.includes(key)) continue;
          if (!worthChasing(key)) continue;
          chained.push(key);
          provenance.set(key, { finding: f, lookup: p });
        }
      };
      if (p.kind === 'cert-transparency') collect(p.names, 3);
      if (p.kind === 'dns' && p.ptrNames) collect(p.ptrNames, 2);
    }
  }
  for (const name of chained.slice(0, 6)) {
    const prov = provenance.get(name);
    const parent = prov?.finding;
    const lookup = prov?.lookup;
    const synthetic = {
      type: 'domain-ref', value: name,
      source: { url: name, sourceType: 'public-source' }, context: 'Discovered through a pivot chain.'
    };
    try {
      const results = await runPivot(synthetic, s.findings, 1);
      for (const r of results) {
        if (!r.searched) r.searched = defaultSearched(r, synthetic);
        r.at = new Date().toISOString();
        r.triggeredBy = parent?.id || null;
      }
      const pageUrl = s.pageData?.url || parent?.source?.url || '';
      const finding = X.makeFinding({
        category: 'identifiers', type: 'domain-ref', value: name,
        // The source is the page under investigation, not the external
        // lookup: the finding surfaced while scanning that page. The lookup
        // that produced it is recorded in surfacedBy.
        source: { url: pageUrl, sourceType: 'public-source', fieldPath: null },
        context: 'Surfaced by automated follow-up research, not observed on the page itself.'
      });
      finding.pivots = results;
      finding.viaChain = parent ? parent.id : null;
      finding.surfacedBy = parent ? {
        findingId: parent.id,
        value: String(parent.value).slice(0, 200),
        lookupLabel: lookup?.label || null,
        lookupSource: lookup?.source || null
      } : null;
      finding.pivotTrigger = `This domain surfaced through follow-up research on "${parent ? String(parent.value).slice(0, 120) : 'an earlier finding'}" (${lookup?.label || 'an earlier lookup'} returned it). It was not observed on the page itself, and it was chased because it shares a registered domain with the scanned page, a target, or observed infrastructure.`;
      finding.pivotAssessment = assessPivotRelationship(finding, s);
      const usable = results.filter(r => r.outcome === 'findings' || r.outcome === 'analysis');
      finding.pivotMarked = usable.length > 0 && (finding.pivotAssessment.connection === 'confirmed' || finding.pivotAssessment.connection === 'possible');
      finding.pivotReason = finding.pivotMarked
        ? `${finding.pivotTrigger} Usable evidence came back from: ${usable.map(r => r.label).join(', ')}. ${finding.pivotAssessment.basis}`
        : usable.length
          ? `${finding.pivotTrigger} Lookups returned data but established no investigative relationship: ${finding.pivotAssessment.basis} The designation was not assigned.`
          : `${finding.pivotTrigger} No usable evidence came back; each source's outcome is recorded below.`;
      finding.relevance = { level: 'unknown', reason: 'Discovered through automated follow-up research rather than direct observation on the page.' };
      s.findings.push(finding);
    } catch { /* budget or network failure: recorded in pivot results */ }
  }
}

// A pivot is only run when the finding carries a specific reason for it.
// Every identifier on a page does not deserve a public lookup.
function pivotTrigger(f) {
  const rel = f.relevance?.level;
  if (rel === 'direct') return 'It matches an investigation target exactly.';
  if (rel === 'potential') return 'It has a possible documented connection to an investigation target.';
  if (f.corroboration && f.corroboration.distinctSources > 1) {
    return `The same value appears in ${f.corroboration.occurrences} captured records from ${f.corroboration.distinctSources} distinct sources.`;
  }
  if (f.type === 'timestamp') return 'Timestamp conversion is local analysis; no outside service is queried.';
  return null;
}

function pickPivotFindings(s) {
  const wanted = [];
  const seenValues = new Set();
  for (const f of s.findings) {
    if (!['ipv4', 'ipv6', 'email', 'timestamp', 'username-candidate', 'account-id', 'domain-ref', 'url'].includes(f.type)) continue;
    const key = f.type + '|' + String(f.value).toLowerCase();
    if (seenValues.has(key)) continue;
    seenValues.add(key);
    const trigger = pivotTrigger(f);
    if (!trigger) continue;
    // Target-connected leads go first.
    if (f.relevance?.level === 'direct' || f.relevance?.level === 'potential') wanted.unshift(f);
    else wanted.push(f);
    f.pivotTrigger = trigger;
    if (wanted.length >= 20) break;
  }
  return wanted.slice(0, 20);
}

function rankAll(s) {
  for (const f of s.findings) f.priority = rankFinding(f);
}

// ---------------------------------------------------------------------------
// Standard public configuration files (section 4: website configuration)
// ---------------------------------------------------------------------------

async function checkSiteConfigs(s, pageUrl, manifestUrl) {
  let origin;
  try { origin = new URL(pageUrl).origin; } catch { return; }
  const checks = [
    { key: 'robots', url: origin + '/robots.txt',
      purpose: 'robots.txt tells crawlers which paths the site asks them to avoid. A listed path is a claim by the site, not proof the path exists, is reachable, or holds anything private.' },
    { key: 'sitemap', url: origin + '/sitemap.xml',
      purpose: 'sitemap.xml lists addresses the site wants search engines to index.' }
  ];
  checks.push({
    key: 'manifest', url: manifestUrl || origin + '/manifest.webmanifest',
    purpose: 'The web app manifest is the site\'s own machine-readable description of itself: name, icons, colors, and sometimes related properties.'
  });
  for (const c of checks) {
    s.coverage.configChecked++;
    let rec;
    try {
      const res = await fetch(c.url, { credentials: 'omit', redirect: 'follow' });
      const text = (await res.text()).slice(0, 120000);
      rec = { key: c.key, url: c.url, status: res.status, ok: res.ok, purpose: c.purpose };
      if (res.ok) {
        await EVIDENCE.putBody(s.tabId, 'config:' + c.key, text);
        if (c.key === 'robots') rec.directives = parseRobots(text);
        if (c.key === 'sitemap') { const locs = [...text.matchAll(/<loc>([^<]+)<\/loc>/gi)].map(m => m[1].trim()); rec.locCount = locs.length; rec.locs = locs.slice(0, 100); }
        if (c.key === 'manifest') { try { rec.manifest = JSON.parse(text); } catch { rec.manifestError = 'The manifest is not valid JSON.'; } }
      }
    } catch (e) {
      rec = { key: c.key, url: c.url, status: null, ok: false, error: String(e.message || e), purpose: c.purpose };
      s.coverage.configFailed.push({ url: c.url, reason: rec.error });
    }
    s.configRecords.push(rec);
  }
}

function parseRobots(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const m = line.match(/^\s*(Disallow|Allow|Sitemap)\s*:\s*(\S+)/i);
    if (m && out.length < 200) out.push({ directive: m[1].toLowerCase(), path: m[2] });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Source maps (section 4): recognize, fetch, and index original sources.
// Recovery is claimed only when the map actually carries source content.
// ---------------------------------------------------------------------------

async function processSourceMaps(s) {
  for (const r of s.requests.values()) {
    if (!r.body) continue;
    const mime = r.response?.mimeType || '';
    if (!(r.type === 'Script' || /javascript|ecmascript/i.test(mime))) continue;
    const ref = X.findSourceMapRef(r.body);
    if (!ref) continue;
    let mapUrl;
    try { mapUrl = new URL(ref, r.url).href; } catch { continue; }
    s.coverage.sourcemapsFound++;
    const rec = { scriptUrl: r.url, requestId: r.requestId, mapUrl, recovered: false, sources: [], sourcesContentCount: 0, error: null };
    try {
      const res = await fetch(mapUrl, { credentials: 'omit' });
      if (!res.ok) throw new Error('HTTP ' + res.status + ' from ' + new URL(mapUrl).hostname);
      const text = await res.text();
      const j = JSON.parse(text);
      rec.sources = (j.sources || []).slice(0, 200);
      rec.sourcesContentCount = (j.sourcesContent || []).filter(c => typeof c === 'string' && c.length).length;
      rec.recovered = rec.sourcesContentCount > 0;
      await EVIDENCE.putBody(s.tabId, r.requestId + '#map', text.slice(0, 2000000));
      (j.sources || []).forEach((name, i) => {
        const content = j.sourcesContent?.[i];
        if (typeof content === 'string' && content && s.sourcemapIndex.length < 100) {
          s.sourcemapIndex.push({ script: r.url, mapUrl, source: name, content: content.slice(0, 100000) });
        }
      });
      if (rec.recovered) s.coverage.sourcemapsRecovered++;
    } catch (e) {
      rec.error = String(e.message || e);
      s.coverage.sourcemapsFailed++;
    }
    s.sourcemaps.push(rec);
    const base = r.url.split('/').pop() || r.url;
    pushLate(s, X.makeFinding({
      category: 'scripts', type: 'sourcemap',
      value: rec.recovered
        ? `Source map for ${base}: ${rec.sourcesContentCount} original source file(s) readable`
        : rec.error
          ? `Source map reference in ${base}; the map could not be retrieved`
          : `Source map for ${base}: original filenames listed, source content not included`,
      source: { url: mapUrl, sourceType: 'script', requestId: r.requestId },
      context: rec.recovered
        ? 'The map carries the original, unminified source. It is stored in the evidence record and searchable.'
        : rec.error
          ? `The script declares sourceMappingURL=${ref}, but fetching it failed: ${rec.error}. Only the reference was discovered; no source was recovered.`
          : 'The map lists original filenames but does not embed their contents. Original source was not recovered.',
      raw: { sources: rec.sources.slice(0, 50), mapUrl, recovered: rec.recovered }
    }));
  }
}

// Findings created after the main build pass (source maps, site configs).
function pushLate(s, f) {
  decorate(f, new Set([...s.requests.values()].map(r => r.url)));
  addFinding(s, f);
}

// ---------------------------------------------------------------------------
// Finding construction
// ---------------------------------------------------------------------------

function addFinding(s, f) {
  // Every finding carries the scan that produced it, so provenance survives
  // exports, deduplication, and consecutive scans on the same tab.
  f.scanId = s.scanId;
  const perCat = s.findings.filter(x => x.category === f.category).length;
  if (perCat >= MAX_FINDINGS_PER_CATEGORY) {
    s.coverage.findingsExcluded++;
    if (s.coverage.findingsExcludedSample.length < 10) {
      s.coverage.findingsExcludedSample.push({ category: f.category, type: f.type, value: String(f.value).slice(0, 120) });
    }
    return;
  }
  s.findings.push(f);
}

// Decorate a finding with resource kind, observation channel, and click
// guarding before it enters the dataset.
function decorate(f, requestedUrls) {
  // Resource classification describes the finding itself. A URL found as a
  // string is classified by its own value and by whether it was actually
  // requested; non-URL values keep whatever kind their producer set.
  const valueIsUrl = typeof f.value === 'string' && /^https?:\/\//i.test(f.value);
  if (!f.resourceKind) {
    if (valueIsUrl) {
      f.resourceKind = X.resourceKind({ url: f.value, requested: !!(requestedUrls && requestedUrls.has(f.value)) });
    } else if (f.type === 'request') {
      f.resourceKind = X.resourceKind({
        url: f.source?.url || '', cdpType: f.cdpType || '', contentType: f.contentType || '', requested: true
      });
    }
  }
  if (!f.observedVia) {
    f.observedVia = (f.source?.sourceType === 'network-request' || f.source?.sourceType === 'network-response' || f.source?.sourceType === 'response-body')
      ? 'network-traffic' : 'source-reference';
  }
  const clickUrl = (typeof f.value === 'string' && f.value.startsWith('http')) ? f.value : (f.source?.url || '');
  f.guarded = X.isStateChangingUrl(clickUrl);
  return f;
}

function buildFindings(s) {
  s.findings = [];
  const seenKeys = new Map(); // dedupe key -> first finding (occurrences preserved as corroboration later)
  const requestedUrls = new Set([...s.requests.values()].map(r => r.url));

  const push = (f, dedupeKey) => {
    decorate(f, requestedUrls);
    const key = dedupeKey || (f.category + '|' + f.type + '|' + String(f.value) + '|' + (f.source?.fieldPath || ''));
    if (seenKeys.has(key)) {
      const first = seenKeys.get(key);
      first.occurrences = (first.occurrences || 1) + 1;
      // Keep each occurrence's source so every one can be inspected, capped.
      if (!first.occurrenceSources) first.occurrenceSources = [first.source];
      if (first.occurrenceSources.length < 50) first.occurrenceSources.push(f.source);
      else s.coverage.occurrenceCap++;
      return;
    }
    seenKeys.set(key, f);
    addFinding(s, f);
  };

  // --- Connections: every request/response -------------------------------
  let reqDone = 0;
  for (const r of s.requests.values()) {
    reqDone++;
    if (reqDone % 20 === 0) setProgress(s, 'findings', reqDone, s.requests.size);
    const hostClass = X.classifyHost(r.url);
    const ct = r.response?.mimeType || r.response?.headers?.['content-type'] || '';
    let reqContext = `${r.type} resource. Status ${r.response?.status ?? 'no response captured'}. Initiated by ${r.initiator?.type || 'unknown'}${r.initiator?.url ? ' at ' + r.initiator.url : ''}.`;
    if (r.precededBy) {
      reqContext += ` Recorded ${r.precededBy.gapMs}ms after a ${r.precededBy.kind} on "${r.precededBy.target}". Timing proximity suggests a connection; it does not prove the interaction caused this request.`;
    }
    const reqFinding = X.makeFinding({
      category: 'connections', type: 'request',
      value: `${r.method} ${r.url}`,
      source: { url: r.url, requestId: r.requestId, sourceType: 'network-request' },
      context: reqContext,
      raw: { headers: scrubHeaders(r.requestHeaders), responseHeaders: scrubHeaders(r.response?.headers), status: r.response?.status, remoteIP: r.response?.remoteIPAddress, initiatorType: r.initiator?.type || null, initiatorUrl: r.initiator?.url || null, timing: { started: r.wallTime, finished: r.finishedAt, bytes: r.encodedDataLength }, hasBody: !!r.body, bodyStored: !!r.bodyStored, bodyChars: r.bodyChars || 0, bodyError: r.bodyError || null, postData: r.postData ? String(r.postData).slice(0, 4000) : null, precededBy: r.precededBy || null, imageMeta: r.imageMeta || null }
    });
    reqFinding.cdpType = r.type;
    reqFinding.contentType = ct;
    push(reqFinding);
    if (r.response?.remoteIPAddress) {
      const ipType = r.response.remoteIPAddress.includes(':') ? 'ipv6' : 'ipv4';
      const info = X.ipInfo(r.response.remoteIPAddress);
      push(X.makeFinding({
        category: 'identifiers', type: ipType,
        value: r.response.remoteIPAddress,
        source: { url: r.url, requestId: r.requestId, sourceType: 'network-response' },
        context: `The server that answered this request, on port ${r.response.remotePort ?? 'unknown'}. Address class: ${info.cls}. Host classification: ${hostClass}.`
      }), 'ip|' + r.response.remoteIPAddress);
    }
    // Parse bodies
    if (r.body) mineBody(s, r, push);
    // Websockets
  }

  for (const ws of s.websockets) {
    push(X.makeFinding({
      category: 'connections', type: 'websocket',
      value: ws.url,
      source: { url: ws.url, requestId: ws.requestId, sourceType: 'network-request' },
      context: `WebSocket channel with ${ws.frames.length} captured frame(s). Open the finding to read the actual messages.`,
      raw: { frames: ws.frames.slice(0, 50) }
    }));
    for (const frame of ws.frames.slice(0, 50)) {
      mineText(s, frame.data, { url: ws.url, sourceType: 'response-body', fieldPath: `websocket frame (${frame.direction})` }, push);
    }
  }

  // --- DOM changes observed while monitoring --------------------------------
  {
    let shown = 0;
    for (const m of s.mutations) {
      if (shown >= 60) { s.coverage.mutationsDropped++; continue; }
      shown++;
      const value = m.kind === 'text'
        ? `Text changed on ${m.target}: "${m.before}" became "${m.after}"`
        : m.kind === 'added'
          ? `Appeared while monitoring: ${m.target} containing "${m.text}"`
          : `Attribute ${m.attribute} changed on ${m.target}`;
      push(X.makeFinding({
        category: 'page', type: 'dom-change', value,
        source: { url: s.pageData?.url || '', sourceType: 'dom', fieldPath: m.target },
        context: 'Recorded by the page observer while monitoring was active. Short-lived content can hold information the static page never shows.',
        raw: m
      }));
    }
  }

  // --- Standard site configuration files ------------------------------------
  for (const rec of s.configRecords) {
    const label = rec.key === 'robots' ? 'robots.txt' : rec.key === 'sitemap' ? 'sitemap.xml' : 'web app manifest';
    if (!rec.ok) {
      pushLate(s, X.makeFinding({
        category: 'page', type: 'site-config',
        value: rec.status === null ? `${label} could not be checked (${rec.error})` : `${label} is not present (HTTP ${rec.status})`,
        source: { url: rec.url, sourceType: 'config-check' },
        context: rec.purpose + (rec.status === 404 ? ' Its absence is normal for many sites.' : ''),
        raw: rec
      }));
      continue;
    }
    let value = `${label} (HTTP ${rec.status})`;
    if (rec.key === 'robots') value = `robots.txt: ${rec.directives?.length || 0} directive(s)`;
    if (rec.key === 'sitemap') value = `sitemap.xml: ${rec.locCount || 0} address(es) listed`;
    if (rec.key === 'manifest' && rec.manifest?.name) value = `web app manifest: "${rec.manifest.name}"`;
    pushLate(s, X.makeFinding({
      category: 'page', type: 'site-config', value,
      source: { url: rec.url, sourceType: 'config-check' },
      context: rec.purpose,
      raw: rec.key === 'robots' ? { directives: rec.directives } : rec.key === 'sitemap' ? { locCount: rec.locCount, locs: rec.locs } : { manifest: rec.manifest, manifestError: rec.manifestError }
    }));
    // robots.txt directives are leads, not verified destinations.
    if (rec.key === 'robots') {
      for (const d of (rec.directives || [])) {
        if (d.directive === 'sitemap') continue;
        push(X.makeFinding({
          category: 'locations', type: 'path', value: d.path,
          source: { url: rec.url, sourceType: 'config-check', fieldPath: `robots.txt ${d.directive}` },
          context: `Listed under "${d.directive}" in robots.txt. Listing does not establish that the path exists, is accessible, or contains anything; it was not fetched.`
        }), 'robots|' + d.directive + '|' + d.path);
      }
    }
  }

  // --- Page structure ------------------------------------------------------
  const p = s.pageData;
  if (p) {
    for (const c of p.comments) {
      push(X.makeFinding({
        category: 'page', type: 'comment', value: c,
        source: { url: p.url, sourceType: 'dom' },
        context: 'An HTML comment embedded in the page source.'
      }));
      mineText(s, c, { url: p.url, sourceType: 'dom', fieldPath: 'HTML comment' }, push);
    }
    for (const hf of p.hiddenFields) {
      const sens = X.classifySensitivity(hf.name, hf.value);
      const confirmed = sens.class === 'confirmed-credential';
      const hfFinding = X.makeFinding({
        category: 'page', type: 'hidden-field',
        value: `${hf.name} = ${confirmed ? X.maskSecret(hf.value) : hf.value}`,
        source: { url: p.url, sourceType: 'dom', fieldPath: `form field "${hf.name}"` },
        context: hf.form ? `Submits to ${hf.form}.` : 'Not attached to a captured form action.',
        redacted: confirmed
      });
      if (sens.class !== 'unknown') {
        hfFinding.sensitivity = sens;
        if (confirmed) { hfFinding.secretValue = hf.value; hfFinding.credentialShaped = true; }
      }
      push(hfFinding);
      if (!confirmed) mineText(s, hf.value, { url: p.url, sourceType: 'dom', fieldPath: `hidden field "${hf.name}"` }, push);
    }
    for (const m of p.metadata) {
      push(X.makeFinding({
        category: 'page', type: 'metadata', value: `${m.key}: ${m.content}`,
        source: { url: p.url, sourceType: 'dom', fieldPath: `meta[${m.key}]` },
        context: 'Page metadata.'
      }));
      mineText(s, m.content, { url: p.url, sourceType: 'dom', fieldPath: `meta[${m.key}]` }, push);
    }
    for (const sd of p.structuredData) {
      push(X.makeFinding({
        category: 'page', type: 'structured-data',
        value: (sd.raw || '').slice(0, 300),
        source: { url: p.url, sourceType: 'dom', fieldPath: 'script[type="application/ld+json"]' },
        context: 'JSON-LD structured data block.'
      }));
      if (sd.json) mineJson(s, sd.json, { url: p.url, sourceType: 'dom', fieldPath: 'jsonld' }, push);
    }
    for (const ej of p.embeddedJson) {
      if (ej.json) mineJson(s, ej.json, { url: p.url, sourceType: 'dom', fieldPath: `embedded JSON${ej.id ? ' #' + ej.id : ''}` }, push);
    }
    for (const f0 of p.forms) {
      push(X.makeFinding({
        category: 'page', type: 'form',
        value: `${f0.method} ${f0.action || '(no action)'}`,
        source: { url: p.url, sourceType: 'dom' },
        context: `Form with fields: ${f0.fields.map(x => x.name).join(', ') || 'none'}.`
      }));
    }
    for (const d of p.dataAttributes) {
      mineText(s, d.value, { url: p.url, sourceType: 'dom', fieldPath: `${d.element}[${d.name}]` }, push);
    }
    for (const src of p.scriptRefs) {
      // Link the reference to the captured network request for the same file
      // when one exists, so the finding opens the actual captured script.
      const req = [...s.requests.values()].find(r => r.url === src);
      push(X.makeFinding({
        category: 'scripts', type: 'script-ref', value: src,
        source: { url: src, sourceType: 'script', requestId: req?.requestId },
        context: `Loaded by ${p.url}. Host classification: ${X.classifyHost(src)}.`
      }));
    }
    for (const [si, code] of p.inlineScripts.entries()) {
      mineText(s, code, { url: p.url, sourceType: 'script', fieldPath: 'inline script', scriptIndex: si }, push);
      mineScriptConfigs(s, code, p.url, push);
    }
    s.coverage.framesInaccessible = p.frames.filter(f => !f.sameOriginAccessible).length;
    for (const fr of p.frames) {
      if (!fr.sameOriginAccessible && fr.src) {
        push(X.makeFinding({
          category: 'page', type: 'frame', value: fr.src,
          source: { url: p.url, sourceType: 'dom' },
          context: 'Cross-origin frame. Its contents are not accessible to the extension and were not inspected.'
        }));
      }
    }

    // --- Browser records ---------------------------------------------------
    for (const item of p.localStorage) {
      const sens = X.classifySensitivity(item.key, item.value);
      const confirmed = sens.class === 'confirmed-credential';
      const lsFinding = X.makeFinding({
        category: 'records', type: 'local-storage',
        value: `${item.key} = ${confirmed ? X.maskSecret(item.value) : String(item.value).slice(0, 200)}`,
        source: { url: p.url, sourceType: 'storage', fieldPath: `localStorage["${item.key}"]` },
        context: 'Stored in this browser by this site.', redacted: confirmed
      });
      if (sens.class !== 'unknown') {
        lsFinding.sensitivity = sens;
        if (confirmed) { lsFinding.secretValue = item.value; lsFinding.credentialShaped = true; }
      }
      push(lsFinding);
      if (!confirmed) mineText(s, item.value, { url: p.url, sourceType: 'storage', fieldPath: `localStorage["${item.key}"]` }, push);
    }
    for (const item of p.sessionStorage) {
      const sens = X.classifySensitivity(item.key, item.value);
      const confirmed = sens.class === 'confirmed-credential';
      const ssFinding = X.makeFinding({
        category: 'records', type: 'session-storage',
        value: `${item.key} = ${confirmed ? X.maskSecret(item.value) : String(item.value).slice(0, 200)}`,
        source: { url: p.url, sourceType: 'storage', fieldPath: `sessionStorage["${item.key}"]` },
        context: 'Stored for this tab session only.', redacted: confirmed
      });
      if (sens.class !== 'unknown') {
        ssFinding.sensitivity = sens;
        if (confirmed) ssFinding.secretValue = item.value;
      }
      ssFinding.credentialShaped = confirmed || sens.class === 'potential-credential';
      push(ssFinding);
    }
    if (Array.isArray(p.indexedDb)) {
      for (const db of p.indexedDb) {
        push(X.makeFinding({
          category: 'records', type: 'indexeddb',
          value: `${db.name} (v${db.version})`,
          source: { url: p.url, sourceType: 'storage', fieldPath: `indexedDB "${db.name}"` },
          context: db.error ? `Database listed but not opened: ${db.error}.` : `Object stores: ${db.stores.join(', ') || 'none'}.`
        }));
      }
    }
    if (Array.isArray(p.cacheStorage)) {
      for (const c of p.cacheStorage) {
        push(X.makeFinding({
          category: 'records', type: 'cache-storage',
          value: `${c.name}: ${c.urls.length} cached resource(s)`,
          source: { url: p.url, sourceType: 'storage', fieldPath: `CacheStorage "${c.name}"` },
          context: 'The Cache Storage API holds responses the site saved for offline or fast loading, usually by a service worker.',
          raw: { urls: c.urls.slice(0, 50), error: c.error || null }
        }));
      }
    }
    if (Array.isArray(p.globalState)) {
      let promoted = 0;
      for (const g of p.globalState) {
        if (g.value === null || g.value === undefined || g.value === 'undefined') continue;
        const interesting = /https?:\/\/|[\w.-]+@[\w.-]+\.[a-z]{2,}|\{.{10,}\}/i.test(String(g.value));
        if (!interesting && promoted >= 8) continue;
        if (promoted >= 25) { s.coverage.findingsExcluded++; continue; }
        promoted++;
        const sens = X.classifySensitivity(g.key, g.value);
        const confirmed = sens.class === 'confirmed-credential';
        const gf = X.makeFinding({
          category: 'page', type: 'global-state',
          value: `window.${g.key} = ${confirmed ? X.maskSecret(g.value) : String(g.value).slice(0, 300)}`,
          source: { url: p.url, sourceType: 'dom', fieldPath: `window.${g.key}` },
          context: 'A browser-side application value exposed on the page\'s global object. Application variables are configuration, not verified personal information.',
          redacted: confirmed
        });
        if (sens.class !== 'unknown') {
          gf.sensitivity = sens;
          if (confirmed) gf.secretValue = String(g.value);
        }
        gf.credentialShaped = confirmed;
        push(gf, 'global|' + g.key);
      }
    }
  }

  // --- Image metadata --------------------------------------------------------
  for (const r of s.requests.values()) {
    if (!r.imageMeta) continue;
    const meta = r.imageMeta;
    if (!meta.fields?.length && !meta.gps) continue; // "no metadata" is stated in the request's evidence view
    const bits = meta.fields.map(f => `${f.key}: ${f.value}`);
    if (meta.gps) bits.push(`GPS coordinates: ${meta.gps.lat.toFixed(5)}, ${meta.gps.lon.toFixed(5)}`);
    push(X.makeFinding({
      category: 'page', type: 'image-metadata',
      value: `${r.url.split('/').pop()}: ${bits.join('; ')}`.slice(0, 400),
      source: { url: r.url, requestId: r.requestId, sourceType: 'network-response' },
      context: 'Metadata embedded in the image file itself. Only fields actually present are listed; nothing was inferred.' + (r.imageRefetched ? ' The browser did not expose the image bytes through the debugger, so the file was retrieved once more, without credentials, to read its metadata.' : ''),
      raw: { imageMeta: meta, imageRefetched: !!r.imageRefetched }
    }), 'imgmeta|' + r.url);
  }

  // --- Console diagnostics -------------------------------------------------
  for (const c of s.consoleLog) {
    push(X.makeFinding({
      category: 'page', type: 'console',
      value: `[${c.level}] ${c.text}`,
      source: { url: c.url || s.pageData?.url || '', sourceType: 'dom' },
      context: c.kind === 'console'
        ? 'A message the page\'s own code wrote to the browser console while monitoring was active.'
        : 'A diagnostic entry recorded by the browser itself (network, security, or rendering).'
    }), 'console|' + c.level + '|' + c.text.slice(0, 80));
  }

  // Cookies. Session-cookie values are usable credentials, so they are
  // masked in the interface and exports; the value stays available in the
  // live session through the reveal control.
  for (const c of s.cookies) {
    const sens = X.classifySensitivity(c.name, c.value);
    const ck = X.makeFinding({
      category: 'records', type: 'cookie',
      value: `${c.name} (${c.domain}) = ${X.maskSecret(c.value)}`,
      source: { url: (c.secure ? 'https://' : 'http://') + c.domain.replace(/^\./, '') + c.path, sourceType: 'cookie', fieldPath: `cookie "${c.name}"` },
      context: `${c.session ? 'Session cookie' : 'Expires ' + new Date(c.expirationDate * 1000).toISOString()}. Secure: ${!!c.secure}. HttpOnly: ${!!c.httpOnly}. This cookie belongs to your own browser session and functions as a session credential.`,
      redacted: true
    });
    ck.sensitivity = sens.class === 'unknown'
      ? { class: 'confirmed-credential', reason: 'A cookie value functions as a session credential for this site regardless of its name.' }
      : sens;
    ck.secretValue = c.value;
    ck.credentialShaped = true;
    push(ck, 'cookie|' + c.name + '|' + c.domain);
  }
}

function scrubHeaders(headers) {
  // Nothing is withheld: these are the browser's own captured headers.
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = String(v).slice(0, 500);
  }
  return out;
}

function mineBody(s, r, push) {
  const contentType = r.response?.headers?.['content-type'] || r.response?.headers?.['Content-Type'] || r.response?.mimeType || '';
  if (X.looksLikeJson(contentType, r.body)) {
    const parsed = X.tryParseJson(r.body);
    if (parsed) { mineJson(s, parsed, { url: r.url, requestId: r.requestId, sourceType: 'response-body' }, push); return; }
  }
  if (/javascript|ecmascript/i.test(contentType) || r.type === 'Script') {
    mineText(s, r.body, { url: r.url, requestId: r.requestId, sourceType: 'script' }, push);
    mineScriptConfigs(s, r.body, r.url, push);
    return;
  }
  mineText(s, r.body, { url: r.url, requestId: r.requestId, sourceType: 'response-body' }, push);
}

// Record fields worth promoting into the findings list. Matching is
// deliberately broad and unanchored: reviewerNotes, accountStatus,
// riskAssessment, decisionReason and similar application-specific names must
// surface. Every scalar field, promoted or not, is indexed for search and
// remains navigable in the evidence viewer's JSON tree.
const MEANINGFUL_KEY_RE = /status|state|decision|review|score|flags?|notes?|comments?|risk|reason|verified|role|title|company|organiz|location|city|country|timezone|bio|about|website|phone|name|relationship|reference|balance|plan|tier|level|permission|scope|created|updated|deleted|expire|email|address|handle|user/i;
const MAX_RECORD_FIELDS_PER_SOURCE = 60;

function mineJson(s, json, src, push) {
  let recordFields = 0;
  X.walkJson(json, (value, path) => {
    if (typeof value !== 'string' && typeof value !== 'number') return;
    const str = String(value);
    const keyName = path.split('.').pop()?.replace(/\[\d+\]$/, '') || '';
    // Index every scalar field for global evidence search, whatever its name.
    if (s.fieldIndex.length < 8000) {
      s.fieldIndex.push({ key: keyName, path, value: str.slice(0, 300), url: src.url || '', requestId: src.requestId || null, meaningful: MEANINGFUL_KEY_RE.test(keyName) });
      s.coverage.fieldsIndexed++;
    } else s.coverage.fieldsIndexSkipped++;
    const sens = X.classifySensitivity(keyName, str);
    if (sens.class !== 'unknown' && str.length > 6) {
      const confirmed = sens.class === 'confirmed-credential';
      const cf = X.makeFinding({
        category: 'identifiers', type: sens.class === 'potential-credential' ? 'jwt' : 'jwt',
        value: confirmed ? X.maskSecret(str) : str,
        source: { ...src, fieldPath: path },
        context: sens.reason
      });
      cf.sensitivity = sens;
      if (confirmed) cf.secretValue = str;
      cf.credentialShaped = true;
      cf.rawValue = str;
      push(cf);
      // Auth metadata (expiry, scheme, nonce fields) is not a usable secret:
      // the same scalar can still carry extractable evidence, most notably a
      // timestamp whose field context (expiresAt is an expiration marker, not
      // a creation date) must be explained. Only true credentials return
      // early; everything else keeps flowing through the extractor.
      if (sens.class !== 'auth-metadata') return;
    }
    const found = X.extractFromText(str);
    emitExtracted(s, found, src, path, push);
    // Numeric identifiers: fields named id/user_id/uid etc.
    if (/^(id|user_?id|uid|account_?id|profile_?id|member_?id|customer_?id)$/i.test(keyName) && str.length >= 3 && str.length <= 40) {
      const aid = X.makeFinding({
        category: 'identifiers', type: 'account-id', value: str,
        source: { ...src, fieldPath: path },
        context: `A numeric or system identifier carried by the field "${keyName}". Identifiers like this often anchor a record to a specific account.`
      });
      aid.rawValue = str;
      push(aid, 'accid|' + path + '|' + str);
    }
    if (/^(username|user_?name|screen_?name|handle|login|slug)$/i.test(keyName) && /^[A-Za-z0-9_.-]{2,40}$/.test(str)) {
      const uc = X.makeFinding({
        category: 'identifiers', type: 'username-candidate', value: str,
        source: { ...src, fieldPath: path },
        context: `Carried by the field "${keyName}", which strongly suggests this string functions as a username on this site.`
      });
      uc.rawValue = str;
      push(uc, 'user|' + str.toLowerCase());
    }
    // Ordinary but meaningful record fields, kept with their exact path.
    if (MEANINGFUL_KEY_RE.test(keyName) && str.length >= 1 && str.length <= 300 && recordFields < MAX_RECORD_FIELDS_PER_SOURCE) {
      recordFields++;
      const rf = X.makeFinding({
        category: 'identifiers', type: 'record-field', value: `${keyName}: ${str}`,
        source: { ...src, fieldPath: path },
        context: `The field "${keyName}" in a structured record returned to the browser. Ordinary fields like this often carry the facts a pattern scanner misses.`
      });
      rf.rawValue = str;
      push(rf, 'field|' + path + '|' + str.slice(0, 80));
    }
  });
}

function mineText(s, text, src, push) {
  if (!text) return;
  const found = X.extractFromText(text);
  emitExtracted(s, found, src, src.fieldPath || null, push);
}

function emitExtracted(s, found, src, path, push) {
  for (const e of found.emails) {
    push(X.makeFinding({
      category: 'identifiers', type: 'email', value: e,
      source: { ...src, fieldPath: path },
      context: 'Observed inside captured page data.'
    }), 'email|' + e.toLowerCase());
  }
  for (const ip of found.ipv4) {
    const info = X.ipInfo(ip);
    push(X.makeFinding({
      category: 'identifiers', type: 'ipv4', value: ip,
      source: { ...src, fieldPath: path },
      context: `Found inside content, not as the answering server address. Address class: ${info.cls}.`
    }), 'ip|' + ip);
  }
  for (const ip of found.ipv6) {
    const info = X.ipInfo(ip);
    push(X.makeFinding({
      category: 'identifiers', type: 'ipv6', value: ip,
      source: { ...src, fieldPath: path },
      context: `Found inside content, not as the answering server address. Address class: ${info.cls}.`
    }), 'ip|' + ip.toLowerCase());
  }
  for (const u of found.uuids) {
    push(X.makeFinding({
      category: 'identifiers', type: 'uuid', value: u,
      source: { ...src, fieldPath: path },
      context: 'A UUID-shaped identifier.'
    }), 'uuid|' + u.toLowerCase());
  }
  for (const u of found.urls.slice(0, 60)) {
    let host = '';
    try { host = new URL(u).hostname; } catch { continue; }
    push(X.makeFinding({
      category: 'locations', type: 'url', value: u.slice(0, 400),
      source: { ...src, fieldPath: path },
      context: `References host ${host} (${X.classifyHost(u)}).`
    }), 'url|' + u);
  }
  for (const pth of found.paths.slice(0, 40)) {
    if (!/\.(js|css|png|jpg|jpeg|gif|svg|webp|woff2?|ico|map)(\?|$)/i.test(pth)) {
      push(X.makeFinding({
        category: 'locations', type: 'path', value: pth,
        source: { ...src, fieldPath: path },
        context: 'A server path. Ordinary asset paths are excluded automatically.'
      }), 'path|' + pth);
    }
  }
  for (const t of found.timestamps.slice(0, 40)) {
    const conv = X.convertTimestamp(t.raw, t.unit);
    const tsKey = String(path || '').split('.').pop()?.replace(/\[\d+\]$/, '') || '';
    const meaning = X.timestampMeaning(tsKey);
    const f = X.makeFinding({
      category: 'identifiers', type: 'timestamp', value: `${t.raw} (${t.unit === 'ms' ? 'milliseconds' : 'seconds'})`,
      source: { ...src, fieldPath: path },
      context: (conv ? `Converts to ${conv.utc}. ` : 'Timestamp-shaped number. ')
        + (tsKey ? `It was found in the field "${tsKey}". ` : '')
        + meaning.note
    });
    f.rawValue = t.raw; f.tsUnit = t.unit; f.converted = conv; f.tsMeaning = meaning.kind;
    push(f, 'ts|' + path + '|' + t.raw);
  }
  for (const j of found.jwtLike) {
    const keyName = String(path || '').split('.').pop() || '';
    const sens = X.classifySensitivity(keyName, j);
    const confirmed = sens.class === 'confirmed-credential';
    const jf = X.makeFinding({
      category: 'identifiers', type: 'jwt',
      value: confirmed ? X.maskSecret(j) : j,
      source: { ...src, fieldPath: path },
      context: sens.class !== 'unknown' ? sens.reason : 'JWT-structured token. Format alone does not confirm a live credential; the field context states what is known.'
    });
    jf.sensitivity = sens.class !== 'unknown' ? sens : { class: 'potential-credential', reason: 'The value has JSON Web Token structure. Format alone does not prove it is a live credential.' };
    if (confirmed) jf.secretValue = j;
    jf.credentialShaped = true;
    push(jf, 'jwt|' + j.slice(0, 24));
  }
}

const CONFIG_KEY_RE = /(config|settings|options|env|constants|appConfig|bootstrap)\s*[:=]\s*(\{[^;]{20,8000}?\})/i;
function mineScriptConfigs(s, code, url, push) {
  const m = String(code).match(CONFIG_KEY_RE);
  if (!m) return;
  let snippet = m[2];
  const found = X.extractFromText(snippet);
  if (found.urls.length || found.emails.length || found.ipv4.length || found.jwtLike.length) {
    push(X.makeFinding({
      category: 'scripts', type: 'script-config',
      value: snippet.slice(0, 600),
      source: { url, sourceType: 'script', fieldPath: m[1] },
      context: `Configuration-style object near "${m[1]}" containing ${found.urls.length} URL(s), ${found.emails.length} email(s).`
    }), 'cfg|' + url + '|' + m[1]);
  }
  emitExtracted(s, found, { url, sourceType: 'script' }, m[1], push);
}

// ---------------------------------------------------------------------------
// Classification + explanation
// ---------------------------------------------------------------------------

function classifyAll(s) {
  for (const f of s.findings) {
    const hostClass = X.classifyHost(f.source?.url || '');
    f.relevance = classifyFinding(f, s.targets, { hostClass });
  }
  linkRecordSiblings(s.findings);
  corroborate(s.findings);
}

function explainAll(s) {
  for (const f of s.findings) {
    f.explanation = explainFinding(f);
    f.insight = quickInsight(f);
  }
}

// ---------------------------------------------------------------------------
// Global evidence search (section 10). One search over everything captured:
// findings, request records and bodies (memory and the IndexedDB store),
// page structure, scripts, storage, console, websocket frames, configuration
// files, and recovered source-map content. Independent of any target.
// ---------------------------------------------------------------------------

function buildMatcher(query, mode) {
  if (mode === 'regex') {
    try { const re = new RegExp(query, 'gi'); return { test: s => { re.lastIndex = 0; return re.test(s); }, find: s => { re.lastIndex = 0; const m = re.exec(s); return m ? m.index : -1; }, len: s => { re.lastIndex = 0; const m = re.exec(s); return m ? m[0].length : query.length; } }; }
    catch (e) { return { error: 'Invalid pattern: ' + String(e.message || e) }; }
  }
  if (mode === 'exact') {
    return { test: s => s.includes(query), find: s => s.indexOf(query), len: () => query.length };
  }
  const q = query.toLowerCase();
  return { test: s => s.toLowerCase().includes(q), find: s => s.toLowerCase().indexOf(q), len: () => query.length };
}

async function searchEvidence(s, tabId, query, mode) {
  const m = buildMatcher(query, mode || 'ci');
  if (m.error) return { ok: false, error: m.error };
  const results = [];
  let scanned = 0;
  let truncated = false;
  const LIMIT = 500;

  const consider = (hay, make) => {
    if (truncated || typeof hay !== 'string' || !hay) return;
    scanned++;
    if (m.test(hay)) {
      if (results.length >= LIMIT) { truncated = true; return; }
      const i = m.find(hay);
      const start = Math.max(0, i - 60);
      results.push({ ...make(), snippet: (start > 0 ? '...' : '') + hay.slice(start, i + m.len(hay) + 60) + (i + 60 < hay.length ? '...' : '') });
    }
  };

  // Findings themselves
  for (const f of s.findings) {
    consider(String(f.value), () => ({ kind: 'finding', findingId: f.id, category: f.category, label: `${f.type}: ${String(f.value).slice(0, 80)}`, location: f.source?.fieldPath || f.source?.url || '' }));
    consider(String(f.context || ''), () => ({ kind: 'finding', findingId: f.id, category: f.category, label: `${f.type}: ${String(f.value).slice(0, 80)}`, location: 'finding context' }));
  }

  // Request records: URLs, payloads, captured bodies (including the IDB store)
  for (const r of s.requests.values()) {
    consider(r.url, () => ({ kind: 'request', requestId: r.requestId, label: `${r.method} ${r.url.slice(0, 90)}`, location: 'request URL' }));
    if (r.postData) consider(String(r.postData), () => ({ kind: 'request', requestId: r.requestId, label: `${r.method} ${r.url.slice(0, 90)}`, location: 'request payload' }));
    let body = r.body;
    if (r.bodyStored) { try { body = await EVIDENCE.getBody(tabId, r.requestId); } catch { body = null; } }
    if (typeof body === 'string') {
      consider(body, () => ({ kind: 'request', requestId: r.requestId, label: `${r.method} ${r.url.slice(0, 90)}`, location: 'response body' }));
    }
  }

  // Indexed JSON fields
  for (const fi of s.fieldIndex) {
    consider(fi.value, () => ({ kind: 'field', requestId: fi.requestId, label: `${fi.key} in ${fi.url.slice(0, 70)}`, location: fi.path }));
    consider(fi.key, () => ({ kind: 'field', requestId: fi.requestId, label: `field "${fi.key}" in ${fi.url.slice(0, 70)}`, location: fi.path }));
  }

  // Page material
  const p = s.pageData;
  if (p) {
    (p.inlineScripts || []).forEach((code, i) => consider(code, () => ({ kind: 'inline-script', scriptIndex: i, label: `Inline script #${i} in ${p.url.slice(0, 60)}`, location: 'inline script' })));
    (p.comments || []).forEach(c0 => consider(c0, () => ({ kind: 'page', label: 'HTML comment', location: p.url })));
    (p.metadata || []).forEach(md => consider(md.content, () => ({ kind: 'page', label: `meta[${md.key}]`, location: p.url })));
    (p.localStorage || []).forEach(it => consider(it.value, () => ({ kind: 'storage', label: `localStorage["${it.key}"]`, location: p.url })));
    (p.sessionStorage || []).forEach(it => consider(it.value, () => ({ kind: 'storage', label: `sessionStorage["${it.key}"]`, location: p.url })));
    (p.structuredData || []).forEach(sd => consider(sd.raw, () => ({ kind: 'page', label: 'JSON-LD structured data', location: p.url })));
    (p.globalState || []).forEach(g => consider(String(g.value ?? ''), () => ({ kind: 'page', label: `window.${g.key}`, location: p.url })));
  }

  // Console diagnostics and websocket frames
  for (const c of s.consoleLog) consider(c.text, () => ({ kind: 'console', label: `[${c.level}] console entry`, location: c.url || '' }));
  for (const ws of s.websockets) {
    ws.frames.forEach(fr => consider(fr.data, () => ({ kind: 'ws-frame', label: `WebSocket ${ws.url.slice(0, 60)}`, location: `${fr.direction} frame` })));
  }

  // Configuration files and recovered source-map content
  for (const rec of s.configRecords) {
    if (rec.ok) {
      try {
        const text = await EVIDENCE.getBody(tabId, 'config:' + rec.key);
        if (text) consider(text, () => ({ kind: 'config', label: rec.url, location: rec.key }));
      } catch { /* skip */ }
    }
  }
  for (const sm of s.sourcemapIndex) {
    consider(sm.content, () => ({ kind: 'sourcemap', requestId: null, label: `Original source ${sm.source}`, location: `map of ${sm.script.slice(0, 60)}` }));
  }

  return { ok: true, query, mode: mode || 'ci', sourcesScanned: scanned, total: results.length, truncated, limit: LIMIT, results };
}

const panelPorts = new Set();
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'clockedf12-panel') return;
  panelPorts.add(port);
  port.onDisconnect.addListener(() => panelPorts.delete(port));
});

function notify(s, msg) {
  const payload = { ...msg, tabId: s.tabId, snapshot: snapshotOf(s) };
  for (const p of panelPorts) { try { p.postMessage(payload); } catch { /* gone */ } }
}

// Progress pings are throttled: a busy page produces hundreds of events per
// second and the panel does not need to re-render for each one.
const lastNotify = new Map();
function notifyThrottled(s, msg, minGapMs = 400) {
  const last = lastNotify.get(s.tabId) || 0;
  const now = Date.now();
  if (now - last < minGapMs) return;
  lastNotify.set(s.tabId, now);
  notify(s, msg);
}

function snapshotOf(s) {
  return {
    tabId: s.tabId, targets: s.targets, status: s.status, scanId: s.scanId,
    startedAt: s.startedAt, stoppedAt: s.stoppedAt,
    findings: s.findings, coverage: s.coverage, errors: s.errors,
    requestCount: s.requests.size, websocketCount: s.websockets.length,
    consoleCount: s.consoleLog.length,
    pageData: s.pageData ? { url: s.pageData.url, title: s.pageData.title, frames: s.pageData.frames, indexedDbError: s.pageData.indexedDbError, limitations: s.pageData.limitations, inlineScriptCount: (s.pageData.inlineScripts || []).length } : null,
    detachReason: s.detachReason,
    progress: s.progress, autoFinishReason: s.autoFinishReason, stopRequested: s.stopRequested,
    captureStart: s.captureStart, lastNetActivity: s.lastNetActivity,
    deadlineAt: s.deadlineAt, extensionsUsed: s.extensionsUsed, followUp: s.followUp,
    processingDeadlineAt: s.processingDeadlineAt
  };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg.action) {
      case 'getActiveTab': {
        const query = Number.isInteger(msg.windowId)
          ? { active: true, windowId: msg.windowId }
          : { active: true, lastFocusedWindow: true };
        const [tab] = await chrome.tabs.query(query);
        sendResponse({ tab: tab ? { id: tab.id, url: tab.url, title: tab.title } : null });
        break;
      }
      case 'start': {
        sendResponse(await startScan(msg.tabId, msg.targets, !!msg.reload, { longer: !!msg.longer }));
        break;
      }
      case 'extendScan': {
        sendResponse(await extendScan(msg.tabId));
        break;
      }
      case 'stop': {
        sendResponse(await stopScan(msg.tabId, msg.mode));
        break;
      }
      case 'getState': {
        let s = sessionFor(msg.tabId);
        if (!s) {
          const stored = await chrome.storage.local.get('session_' + msg.tabId);
          sendResponse({ snapshot: stored['session_' + msg.tabId] || null });
        } else {
          sendResponse({ snapshot: snapshotOf(s) });
        }
        break;
      }
      case 'clearSession': {
        sessions.delete(msg.tabId);
        await chrome.storage.local.remove('session_' + msg.tabId);
        await EVIDENCE.clearTab(msg.tabId);
        sendResponse({ ok: true });
        break;
      }
      case 'getRequestEvidence': {
        const s = sessionFor(msg.tabId);
        const r = s ? s.requests.get(msg.requestId) : null;
        if (!r) {
          // Service worker may have restarted; fall back to the persisted
          // request index plus the IndexedDB evidence store.
          const stored = (await chrome.storage.local.get('session_' + msg.tabId))['session_' + msg.tabId];
          const rl = stored?.requestsLite?.find(x => x.requestId === msg.requestId);
          const body = await EVIDENCE.getBody(msg.tabId, msg.requestId);
          if (!rl && body === null) { sendResponse({ ok: false, error: 'That request is no longer in the session record.' }); break; }
          sendResponse({
            ok: true,
            request: {
              url: rl?.url || '(persisted request)', method: rl?.method || 'GET', type: rl?.type || null,
              status: rl?.status ?? null,
              requestHeaders: {}, responseHeaders: {},
              body, bodySource: body !== null ? 'evidence-store' : 'unavailable',
              bodyCaptured: body !== null, bodyTruncated: false,
              bodyError: body === null ? 'The full record predates a service-worker restart; only the persisted summary survived.' : null,
              persistedSummary: true
            }
          });
          break;
        }
        let body = r.body;
        let bodySource = 'memory';
        if (r.bodyStored) {
          body = await EVIDENCE.getBody(msg.tabId, msg.requestId);
          bodySource = body === null ? 'unavailable' : 'evidence-store';
        }
        sendResponse({
          ok: true,
          request: {
            url: r.url, method: r.method, type: r.type,
            requestHeaders: scrubHeaders(r.requestHeaders),
            responseHeaders: scrubHeaders(r.response?.headers),
            status: r.response?.status ?? null,
            statusText: r.response?.statusText || null,
            mimeType: r.response?.mimeType || null,
            remoteIP: r.response?.remoteIPAddress || null,
            remotePort: r.response?.remotePort || null,
            fromCache: r.response?.fromCache || false,
            initiator: r.initiator || null,
            precededBy: r.precededBy || null,
            imageMeta: r.imageMeta || null,
            sourcemap: (s.sourcemaps || []).find(x => x.requestId === r.requestId) || null,
            postData: r.postData ? String(r.postData).slice(0, 8000) : null,
            timing: { started: r.wallTime ?? null, finished: r.finishedAt ?? null, bytes: r.encodedDataLength || 0 },
            redirects: r.redirects || [],
            loadError: r.loadError || null,
            body, bodySource,
            bodyCaptured: !!r.bodyCaptured,
            bodyTruncated: !!r.bodyTruncated,
            bodyError: r.bodyError || null
          }
        });
        break;
      }
      case 'getInlineScript': {
        const s = sessionFor(msg.tabId);
        let code = s?.pageData?.inlineScripts?.[msg.index];
        let pageUrl = s?.pageData?.url;
        if (code === undefined) {
          const stored = (await chrome.storage.local.get('session_' + msg.tabId))['session_' + msg.tabId];
          code = stored?.pageData?.inlineScripts?.[msg.index];
          pageUrl = stored?.pageData?.url;
        }
        if (code === undefined) { sendResponse({ ok: false, error: 'That inline script is no longer in the session record.' }); break; }
        sendResponse({ ok: true, code, index: msg.index, pageUrl });
        break;
      }
      case 'searchEvidence': {
        const s = sessionFor(msg.tabId);
        if (!s) { sendResponse({ ok: false, error: 'No live session for this tab. Run a scan first.' }); break; }
        if (!msg.query || !String(msg.query).trim()) { sendResponse({ ok: false, error: 'Enter something to search for.' }); break; }
        sendResponse(await searchEvidence(s, msg.tabId, String(msg.query), msg.mode));
        break;
      }
      case 'getWebsocket': {
        const s = sessionFor(msg.tabId);
        const ws = s ? s.websockets.find(w => w.requestId === msg.requestId) : null;
        if (!ws) { sendResponse({ ok: false, error: 'That channel is no longer in the session record.' }); break; }
        sendResponse({ ok: true, url: ws.url, created: ws.created, frames: ws.frames });
        break;
      }
      case 'getSourceMap': {
        const s = sessionFor(msg.tabId);
        const rec = s ? s.sourcemaps.find(x => x.requestId === msg.requestId || x.mapUrl === msg.mapUrl) : null;
        if (!rec) { sendResponse({ ok: false, error: 'No source map record for this script.' }); break; }
        let mapText = null;
        try { mapText = await EVIDENCE.getBody(msg.tabId, rec.requestId + '#map'); } catch { /* gone */ }
        sendResponse({ ok: true, record: rec, mapText });
        break;
      }
      case 'getConfigBody': {
        let text = null;
        try { text = await EVIDENCE.getBody(msg.tabId, 'config:' + msg.key); } catch { /* gone */ }
        if (text === null) { sendResponse({ ok: false, error: 'The captured file body is no longer available.' }); break; }
        sendResponse({ ok: true, text });
        break;
      }
      case 'reclassify': {
        const s = sessionFor(msg.tabId);
        if (s) {
          s.targets = (msg.targets || []).map(normalizeTarget).filter(Boolean);
          classifyAll(s); rankAll(s); explainAll(s);
          await persist(msg.tabId);
          notify(s, { type: 'state' });
          sendResponse({ ok: true });
        } else sendResponse({ ok: false, error: 'No live session.' });
        break;
      }
      default:
        sendResponse({ ok: false, error: 'Unknown action.' });
    }
  })().catch(e => sendResponse({ ok: false, error: String(e.message || e) }));
  return true;
});

// Open the side panel when the toolbar icon is clicked.
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

// Internal handle for automated verification. Exposes the same code paths the
// panel drives; it is not reachable from web pages or other extensions.
globalThis.__clockedf12Internal = { startScan, stopScan, extendScan, sessionFor, snapshotOf, pivotDomain, pivotIp, resumeCapturingSessions };
