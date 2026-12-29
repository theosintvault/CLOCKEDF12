// CLOCKEDF12 side panel controller. View layer only.
// Two distinct interactions per finding:
//   - clicking the finding opens the evidence viewer for its source
//   - clicking the arrow expands the explanation beneath it

const CATEGORIES = [
  ['connections', 'Connections'],
  ['identifiers', 'Identifiers'],
  ['locations', 'Site Locations'],
  ['scripts', 'Scripts & Code'],
  ['page', 'Page Intelligence'],
  ['records', 'Browser Records']
];

const STATE_LABELS = {
  attaching: 'Attaching',
  capturing: 'Capturing',
  settling: 'Settling',
  processing: 'Processing',
  pivoting: 'Investigating',
  completed: 'Completed',
  completed_with_limitations: 'Completed with limitations',
  failed: 'Failed',
  stopped_by_user: 'Stopped by user',
  notstarted: 'Not started'
};

const REL_LABELS = {
  direct: 'Directly related',
  potential: 'Potentially related',
  unrelated: 'Unrelated',
  unknown: 'Cannot determine'
};

const TYPE_HINTS = {
  email: 'An email address found in captured data.',
  ipv4: 'An IPv4 network address.', ipv6: 'An IPv6 network address.',
  uuid: 'A system-generated identifier.', url: 'A web address.',
  path: 'A server path reference.', timestamp: 'A numeric point in time.',
  jwt: 'A token-structured value, shown in full. Treat it as live.',
  cookie: 'A cookie in your browser for this site.',
  'local-storage': 'A local storage entry.', 'session-storage': 'A session storage entry.',
  indexeddb: 'A browser database.', comment: 'An HTML comment.',
  'hidden-field': 'A form field not shown on screen.', metadata: 'Page metadata.',
  'structured-data': 'Machine-readable page data.', 'script-ref': 'A JavaScript file.',
  'script-config': 'A configuration object in script source.', request: 'A network request.',
  websocket: 'A persistent two-way connection.', 'account-id': 'A system or account identifier.',
  'username-candidate': 'A string carried by a username-like field.',
  'record-field': 'A plain field from a structured record.', console: 'A console or browser diagnostic.',
  form: 'An HTML form.', frame: 'An embedded frame.', 'domain-ref': 'A domain from follow-up research.',
  'dom-change': 'A change to the page observed while monitoring was active.',
  'site-config': 'robots.txt, sitemap.xml, or the web app manifest.',
  sourcemap: 'A source map linking minified code to its original source.',
  'image-metadata': 'Metadata embedded in an image file.',
  'global-state': 'A browser-side application value.',
  'cache-storage': 'A Cache Storage entry saved by the site.'
};

const PRIORITY_LABELS = {
  high: 'HIGH INTEREST', review: 'WORTH REVIEWING', routine: 'ROUTINE', undetermined: 'UNDETERMINED'
};
const PRIORITY_WEIGHT = { high: 0, review: 1, routine: 2, undetermined: 3 };

// Combined-view ordering: High Interest first, then findings with a usable
// potential pivot, then Worth Reviewing, then Undetermined, then Routine.
// A high-interest finding that also has a pivot stays in High Interest.
function priorityBucket(f) {
  const lvl = f.priority?.level || 'undetermined';
  if (lvl === 'high') return 'high';
  if (f.pivotMarked) return 'pivot';
  if (lvl === 'review') return 'review';
  if (lvl === 'routine') return 'routine';
  return 'undetermined';
}
const BUCKET_ORDER = { high: 0, pivot: 1, review: 2, undetermined: 3, routine: 4 };
const BUCKET_LABELS = {
  high: 'High Interest', pivot: 'Potential Pivots', review: 'Worth Reviewing',
  undetermined: 'Undetermined', routine: 'Routine'
};

// Short plain-language definitions for technical terms in the evidence viewer.
const TERMS = {
  'URL': 'Uniform Resource Locator: the full address of the resource.',
  'Method': 'The HTTP action requested. GET retrieves, POST sends data, others exist.',
  'Status': 'The HTTP response code. 200 means success, 403 means refused, 404 means not found, 5xx means a server error.',
  'Resource type': 'How the browser classified this load: document, script, stylesheet, data request, and so on.',
  'Content type': 'The MIME type: the format the server says this body is in, such as application/json or text/html.',
  'Served by': 'The network address of the server that answered. It identifies infrastructure, not a person.',
  'From cache': 'Whether the browser reused a stored copy instead of receiving a fresh one.',
  'Initiated by': 'What caused the request, as recorded by the browser: the parser, a script, a redirect, or something else.',
  'Bytes transferred': 'How much data the response carried over the network.',
  'Request ID': 'The internal identifier Chrome assigned to this specific request.',
  'Redirects': 'Addresses that forwarded here before the final response.',
  'Load error': 'Why the request failed to complete, if it did.'
};

const PAGE_SIZE = 100;

let activeTab = null;
let panelWindowId = null;
let pinnedTabId = null;
let snapshot = null;

function blockedPage(url) {
  return !/^https?:\/\//i.test(String(url || ''));
}

async function adoptTab(tab) {
  if (!tab || (pinnedTabId !== null && tab.id !== pinnedTabId)) return;
  activeTab = tab;
  $('#currentSite').textContent = safeHost(tab.url);
  const { snapshot: stored } = await send({ action: 'getState', tabId: tab.id });
  snapshot = stored || null;
  targets = (stored?.targets || []).map(t => t.raw);
  renderChips();
  render();
}

async function freshActiveTab() {
  if (pinnedTabId !== null) {
    try { return await chrome.tabs.get(pinnedTabId); } catch { return null; }
  }
  const [tab] = await chrome.tabs.query({ active: true, windowId: panelWindowId });
  return tab || null;
}

chrome.tabs.onActivated.addListener(async info => {
  if (info.windowId !== panelWindowId || pinnedTabId !== null) return;
  try { await adoptTab(await chrome.tabs.get(info.tabId)); } catch { /* tab closed */ }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (tabId === activeTab?.id && (changeInfo.url || changeInfo.status === 'complete')) {
    await adoptTab(tab);
  }
});

chrome.tabs.onRemoved.addListener(async tabId => {
  if (tabId !== activeTab?.id || pinnedTabId !== null) return;
  await adoptTab(await freshActiveTab());
});
let targets = [];
let activeCategory = 'all'; // 'all' shows every category, ranked by priority
let activeFilter = 'all';
let activePriority = null;  // null | high | pivot | review | undetermined | routine
let activeSort = 'priority';
let searchText = '';
let shownCount = PAGE_SIZE;
let expanded = new Set();
const revealed = new Set(); // finding ids whose protected value was revealed

const $ = sel => document.querySelector(sel);
const port = chrome.runtime.connect({ name: 'clockedf12-panel' });

port.onMessage.addListener(msg => {
  if (!activeTab || msg.tabId !== activeTab.id) return;
  if (msg.snapshot) { snapshot = msg.snapshot; render(); }
});

function send(msg) {
  return new Promise(res => chrome.runtime.sendMessage(msg, res));
}

async function init() {
  const pin = new URLSearchParams(location.search).get('tab');
  pinnedTabId = pin ? Number(pin) : null;
  const win = await chrome.windows.getCurrent();
  panelWindowId = win.id;
  const tab = await freshActiveTab();
  if (tab) await adoptTab(tab);
  else {
    $('#currentSite').textContent = '(no active tab)';
    render();
  }
}

function safeHost(url) {
  try { const u = new URL(url); return u.hostname + (u.pathname !== '/' ? u.pathname.slice(0, 40) : ''); }
  catch { return String(url || '').slice(0, 60); }
}

// ---------- targets ----------
function renderChips() {
  const box = $('#targetChips');
  box.innerHTML = '';
  targets.forEach((t, i) => {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = t;
    const x = document.createElement('button');
    x.textContent = '×';
    x.title = 'Remove';
    x.onclick = async () => {
      targets.splice(i, 1);
      renderChips();
      if (snapshot && snapshot.status !== 'capturing' && snapshot.status !== 'settling') {
        await send({ action: 'reclassify', tabId: activeTab.id, targets });
      }
    };
    chip.appendChild(x);
    box.appendChild(chip);
  });
}

$('#addTarget').onclick = () => {
  const v = $('#targetInput').value.trim();
  if (v && !targets.includes(v)) { targets.push(v); $('#targetInput').value = ''; renderChips(); }
};
$('#targetInput').addEventListener('keydown', e => { if (e.key === 'Enter') $('#addTarget').click(); });

// ---------- scan control ----------
$('#startBtn').onclick = async () => {
  const tab = await freshActiveTab();
  if (!tab) { setDetail('Select a website tab and start the scan again.'); return; }
  await adoptTab(tab);
  if (blockedPage(tab.pendingUrl || tab.url)) {
    setDetail('Chrome blocks extensions from inspecting browser pages, extension pages, and non-web URLs. Open a normal website in this tab and start the scan again.');
    return;
  }
  const res = await send({ action: 'start', tabId: tab.id, targets, reload: $('#reloadOpt').checked });
  if (!res.ok) setDetail(res.error || 'Failed to start.');
  const { snapshot: s } = await send({ action: 'getState', tabId: tab.id });
  if (s) { snapshot = s; render(); }
};

// Stop offers a real choice: analyze what was collected, or stop without
// analyzing. A user stop is never presented as a failure.
$('#stopBtn').onclick = () => {
  $('#stopChoice').classList.remove('hidden');
  $('#stopBtn').disabled = true;
};
$('#stopAnalyze').onclick = async () => {
  $('#stopChoice').classList.add('hidden');
  await send({ action: 'stop', tabId: activeTab.id, mode: 'analyze' });
  const { snapshot: s } = await send({ action: 'getState', tabId: activeTab.id });
  if (s) { snapshot = s; render(); }
};
$('#stopDiscard').onclick = async () => {
  $('#stopChoice').classList.add('hidden');
  await send({ action: 'stop', tabId: activeTab.id, mode: 'discard' });
  const { snapshot: s } = await send({ action: 'getState', tabId: activeTab.id });
  if (s) { snapshot = s; render(); }
};

// Run Longer. During capture it grants one bounded extension of the active
// scan. After a finished scan it starts a separate, longer follow-up scan;
// a completed capture is never reopened or padded after the fact.
$('#longerBtn').onclick = async () => {
  const tab = await freshActiveTab();
  if (!tab) { setDetail('Select a website tab and start the scan again.'); return; }
  await adoptTab(tab);
  if (blockedPage(tab.pendingUrl || tab.url)) {
    setDetail('Chrome blocks extensions from inspecting browser pages, extension pages, and non-web URLs. Open a normal website in this tab and start the scan again.');
    return;
  }
  if (snapshot && (snapshot.status === 'capturing' || snapshot.status === 'settling')) {
    const res = await send({ action: 'extendScan', tabId: tab.id });
    if (!res.ok) setDetail(res.error || 'Could not extend the scan.');
  } else {
    const res = await send({ action: 'start', tabId: tab.id, targets, reload: $('#reloadOpt').checked, longer: true });
    if (!res.ok) setDetail(res.error || 'Failed to start.');
  }
  const { snapshot: s } = await send({ action: 'getState', tabId: tab.id });
  if (s) { snapshot = s; render(); }
};

// ---------- tabs ----------
document.querySelectorAll('.tab').forEach(tab => {
  tab.onclick = () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
    $('#view-' + tab.dataset.view).classList.remove('hidden');
  };
});

// ---------- filters and search ----------
document.querySelectorAll('.filter').forEach(b => {
  b.onclick = () => {
    document.querySelectorAll('.filter').forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    activeFilter = b.dataset.filter;
    shownCount = PAGE_SIZE;
    renderFindings();
  };
});

$('#sortSelect').addEventListener('change', e => {
  activeSort = e.target.value;
  shownCount = PAGE_SIZE;
  renderFindings();
});

$('#findingsSearch').addEventListener('input', e => {
  searchText = e.target.value.trim().toLowerCase();
  shownCount = PAGE_SIZE;
  renderFindings();
});

$('#loadMore').onclick = () => {
  shownCount += PAGE_SIZE;
  renderFindings();
};

function setDetail(t) { $('#statusDetail').textContent = t || ''; }

// ---------- rendering ----------
function render() {
  const st = snapshot?.status || 'notstarted';
  const badge = $('#stateBadge');
  badge.textContent = STATE_LABELS[st] || st;
  badge.className = 'state-badge st-' + st;

  const capturing = st === 'capturing' || st === 'settling';
  const busy = capturing || st === 'attaching' || st === 'processing' || st === 'pivoting';
  $('#startBtn').disabled = busy;
  $('#stopBtn').disabled = !capturing;
  if (!capturing) $('#stopChoice').classList.add('hidden');

  const bar = $('#progressBar');
  const fill = $('#progressFill');
  const longer = $('#longerBtn');
  if (capturing) {
    longer.classList.remove('hidden');
    const used = snapshot?.extensionsUsed || 0;
    longer.disabled = used >= 1;
    longer.textContent = used >= 1 ? 'Extended' : 'Run Longer';
  } else if (st === 'completed' || st === 'completed_with_limitations') {
    longer.classList.remove('hidden');
    longer.disabled = false;
    longer.textContent = 'Run Longer Follow-Up Scan';
  } else {
    longer.classList.add('hidden');
  }

  if (capturing) {
    // Live counters, indeterminate copper indicator: capture ends itself when
    // the network settles or the hard window closes.
    bar.classList.remove('hidden');
    fill.classList.add('indeterminate');
    fill.style.width = '40%';
    const n = snapshot?.requestCount || 0;
    if (st === 'settling') {
      setDetail(`Collection window satisfied. Waiting for the network to go quiet; the scan finishes itself. ${n} requests observed so far.`);
    } else if (snapshot?.extensionsUsed) {
      setDetail(`Extended scan running. Analysis will begin when collection finishes. ${n} requests observed so far.`);
    } else {
      setDetail(`Scanning the page. ${n} requests observed. Analysis will begin automatically.`);
    }
  } else if (st === 'attaching') {
    bar.classList.remove('hidden');
    fill.classList.add('indeterminate');
    fill.style.width = '40%';
    setDetail('Attaching to the page and starting observation. The scan finishes itself when collection is done.');
  } else if (st === 'processing' || st === 'pivoting') {
    bar.classList.remove('hidden');
    fill.classList.remove('indeterminate');
    const pr = snapshot?.progress;
    if (pr && pr.total) {
      const pct = Math.max(4, Math.round(100 * pr.done / pr.total));
      fill.style.width = pct + '%';
      setDetail(pr.phase === 'pivot'
        ? `Investigating lead ${Math.min(pr.done + 1, pr.total)} of ${pr.total} against public sources...`
        : `Analyzing ${pr.done} of ${pr.total} records...`);
    } else {
      fill.classList.add('indeterminate');
      fill.style.width = '40%';
      setDetail(st === 'pivoting' ? 'Investigating potential leads.' : 'Processing captured evidence.');
    }
  } else {
    bar.classList.add('hidden');
    fill.classList.remove('indeterminate');
    if (snapshot?.detachReason) setDetail(snapshot.detachReason);
    else if (st === 'completed_with_limitations') setDetail('Completed with limitations: some material could not be fully captured or inspected. See Coverage & Limitations.' + (snapshot?.autoFinishReason ? ' ' + snapshot.autoFinishReason : ''));
    else if (st === 'failed') setDetail(snapshot?.errors?.[0] || 'Scan failed.');
    else if (st === 'completed') setDetail('Investigation complete.' + (snapshot?.autoFinishReason ? ' ' + snapshot.autoFinishReason : ''));
    else setDetail('');
  }

  renderCategories();
  renderPriorityChips();
  renderSummaryLine();
  renderFindings();
  renderCoverage();
  const total = snapshot?.findings?.length || 0;
  $('#findingTotal').textContent = total + (total === 1 ? ' finding' : ' findings');
  $('#emptyState').style.display = total ? 'none' : 'block';
}

// First-impression summary: the shape of the whole scan in one line, with
// real counts only. No dashboard, no decoration.
function renderSummaryLine() {
  const el = $('#summaryLine');
  const findings = snapshot?.findings || [];
  if (!findings.length) { el.textContent = ''; el.classList.add('hidden'); return; }
  const review = findings.filter(f => f.priority?.level === 'high' || f.priority?.level === 'review').length;
  const pivots = findings.filter(f => f.pivotMarked).length;
  const parts = [`${findings.length} findings collected.`];
  parts.push(`${review} warrant closer review.`);
  parts.push(`${pivots} potential pivot${pivots === 1 ? '' : 's'} identified.`);
  el.textContent = parts.join(' ');
  el.classList.remove('hidden');
}

// Clickable priority-count summary chips. Actual counts only; clicking one
// narrows the list to that bucket, clicking it again releases the filter.
function renderPriorityChips() {
  const box = $('#priorityChips');
  box.innerHTML = '';
  const findings = snapshot?.findings || [];
  if (!findings.length) { box.classList.add('hidden'); return; }
  box.classList.remove('hidden');
  const counts = { high: 0, pivot: 0, review: 0, undetermined: 0, routine: 0 };
  for (const f of findings) counts[priorityBucket(f)]++;
  for (const key of ['high', 'pivot', 'review', 'undetermined', 'routine']) {
    const b = document.createElement('button');
    b.className = 'pchip pchip-' + key + (activePriority === key ? ' active' : '');
    b.textContent = `${BUCKET_LABELS[key]} ${counts[key]}`;
    b.onclick = () => {
      activePriority = activePriority === key ? null : key;
      shownCount = PAGE_SIZE;
      renderPriorityChips();
      renderFindings();
    };
    box.appendChild(b);
  }
}

function renderCategories() {
  const bar = $('#categoryBar');
  bar.innerHTML = '';
  const counts = { all: snapshot?.findings?.length || 0 };
  for (const f of snapshot?.findings || []) counts[f.category] = (counts[f.category] || 0) + 1;
  if (activeCategory !== 'all' && !(counts[activeCategory] > 0)) activeCategory = 'all';
  const cards = [['all', 'All Findings'], ...CATEGORIES];
  for (const [key, label] of cards) {
    const b = document.createElement('button');
    b.className = 'cat-card' + (key === activeCategory ? ' active' : '');
    b.innerHTML = `<div class="cat-name">${label}</div><div class="cat-count">${counts[key] || 0}</div>`;
    b.onclick = () => { activeCategory = key; shownCount = PAGE_SIZE; renderCategories(); renderFindings(); };
    bar.appendChild(b);
  }
}

function filteredFindings() {
  if (!snapshot?.findings) return [];
  let items = activeCategory === 'all'
    ? [...snapshot.findings]
    : snapshot.findings.filter(f => f.category === activeCategory);
  if (activePriority) items = items.filter(f => priorityBucket(f) === activePriority);
  if (activeFilter === 'sensitive') items = items.filter(f => f.sensitivity && (f.sensitivity.class === 'confirmed-credential' || f.sensitivity.class === 'potential-credential'));
  else if (activeFilter !== 'all') items = items.filter(f => (f.relevance?.level || 'unknown') === activeFilter);
  if (searchText) {
    items = items.filter(f =>
      String(f.value).toLowerCase().includes(searchText) ||
      String(f.source?.url || '').toLowerCase().includes(searchText) ||
      String(f.source?.fieldPath || '').toLowerCase().includes(searchText));
  }
  const rank = { direct: 0, potential: 1, unknown: 2, unrelated: 3 };
  if (activeSort === 'chronological') {
    items.sort((a, b) => String(a.capturedAt).localeCompare(String(b.capturedAt)));
  } else if (activeSort === 'source') {
    items.sort((a, b) => String(a.source?.url || '').localeCompare(String(b.source?.url || '')) || String(a.value).localeCompare(String(b.value)));
  } else {
    // priority: combined buckets first, relevance as tiebreak
    items.sort((a, b) =>
      (BUCKET_ORDER[priorityBucket(a)] - BUCKET_ORDER[priorityBucket(b)]) ||
      (rank[a.relevance?.level || 'unknown'] - rank[b.relevance?.level || 'unknown']));
  }
  return items;
}

function renderFindings() {
  const list = $('#findingsList');
  list.innerHTML = '';
  const items = filteredFindings();
  const shown = items.slice(0, shownCount);

  // Honest counts: what exists, what is displayed, what was excluded upstream.
  const c = snapshot?.coverage || {};
  const excludedBits = [];
  if (c.findingsExcluded) excludedBits.push(`${c.findingsExcluded} excluded by collection limits`);
  if (c.bodiesSkippedCap) excludedBits.push(`${c.bodiesSkippedCap} bodies over the capture cap`);
  const countsText = items.length
    ? `showing ${shown.length} of ${items.length}` + (excludedBits.length ? ` · ${excludedBits.join(' · ')}` : '')
    : (excludedBits.length ? excludedBits.join(' · ') : '');
  $('#listCounts').textContent = countsText;

  for (const f of shown) list.appendChild(renderFinding(f));

  const more = $('#loadMore');
  if (items.length > shown.length) {
    more.classList.remove('hidden');
    more.textContent = `Show more (${items.length - shown.length} remaining)`;
  } else more.classList.add('hidden');

  if (!items.length) {
    const d = document.createElement('div');
    d.className = 'empty-state';
    d.textContent = 'No findings in this view. Filters and search never delete evidence; switch the filter, category, or search text to see the rest.';
    list.appendChild(d);
  }
}

// A protected finding stores its value masked (that is what exports carry)
// and the full secret separately for in-session reveal. The mask is
// deterministic, so swapping back is exact.
function maskOf(secret) {
  const s = String(secret ?? '');
  if (s.length <= 8) return '(protected, ' + s.length + ' characters)';
  return s.slice(0, 3) + '...(protected: ' + s.length + ' characters)...' + s.slice(-3);
}
function displayValue(f) {
  const base = typeof f.value === 'string' ? f.value : JSON.stringify(f.value);
  if (f.secretValue && revealed.has(f.id)) return String(base).split(maskOf(f.secretValue)).join(f.secretValue);
  return base;
}

function renderFinding(f) {
  const wrap = document.createElement('div');
  wrap.className = 'finding rel-' + (f.relevance?.level || 'unknown') + (expanded.has(f.id) ? ' open' : '');

  const row = document.createElement('div');
  row.className = 'finding-row';

  const type = document.createElement('span');
  type.className = 'f-type';
  type.textContent = f.type;
  type.title = TYPE_HINTS[f.type] || f.type;

  const val = document.createElement('span');
  val.className = 'f-value';
  const shownValue = displayValue(f);
  val.textContent = shownValue;
  val.title = f.secretValue && !revealed.has(f.id)
    ? shownValue + ' (protected: reveal in the finding detail)'
    : shownValue;

  row.appendChild(type);
  row.appendChild(val);

  // Category stays visible on every finding in the combined view.
  if (activeCategory === 'all') {
    const cat = document.createElement('span');
    cat.className = 'f-cat';
    cat.textContent = (CATEGORIES.find(c => c[0] === f.category) || [null, f.category])[1];
    row.appendChild(cat);
  }

  if (f.occurrences > 1) {
    const occ = document.createElement('span');
    occ.className = 'f-occ';
    occ.textContent = '×' + f.occurrences;
    occ.title = `Seen ${f.occurrences} times. Open the finding to inspect each occurrence.`;
    row.appendChild(occ);
  }

  if (f.pivotMarked) {
    const pv = document.createElement('span');
    pv.className = 'f-pivot';
    pv.textContent = 'POTENTIAL PIVOT FOUND';
    pv.title = f.pivotReason || f.pivotTrigger || 'Follow-up research returned usable evidence. Open the finding for the full reason.';
    row.appendChild(pv);
  }

  if (f.priority) {
    const pri = document.createElement('span');
    pri.className = 'f-pri pri-' + f.priority.level;
    pri.textContent = PRIORITY_LABELS[f.priority.level] || 'UNDETERMINED';
    pri.title = 'Investigative priority: ' + (PRIORITY_LABELS[f.priority.level] || '') + '. ' + (f.priority.reason || '');
    row.appendChild(pri);
  }

  const rel = document.createElement('span');
  rel.className = 'f-rel ' + (f.relevance?.level || 'unknown');
  rel.title = f.relevance ? (REL_LABELS[f.relevance.level] + ': ' + (f.relevance.reason || '')) : '';
  row.appendChild(rel);

  const arrow = document.createElement('span');
  arrow.className = 'f-arrow';
  arrow.textContent = '▶';
  arrow.title = 'Expand the explanation';
  row.appendChild(arrow);

  // Two separate interactions: arrow expands the explanation; the rest of the
  // row opens the evidence viewer for the finding's source.
  arrow.onclick = ev => {
    ev.stopPropagation();
    if (expanded.has(f.id)) expanded.delete(f.id); else expanded.add(f.id);
    wrap.classList.toggle('open');
  };
  row.onclick = () => openViewer(f);

  wrap.appendChild(row);

  if (f.insight) {
    const ins = document.createElement('span');
    ins.className = 'f-insight';
    ins.textContent = f.insight;
    wrap.appendChild(ins);
  }

  wrap.appendChild(renderDetail(f));
  return wrap;
}

function renderDetail(f) {
  const d = document.createElement('div');
  d.className = 'f-detail';
  const ex = f.explanation || {};

  const blocks = [
    ['Investigative priority', f.priority ? `${PRIORITY_LABELS[f.priority.level] || f.priority.level}. ${f.priority.reason}` : null],
    ['Sensitive value handling', ex.sensitivity],
    ['What am I looking at?', ex.what],
    ['Where did CLOCKEDF12 find this?', ex.where],
    ['Why did it appear?', ex.why],
    ['What information does it contain?', ex.contains],
    ['Is this connected to my investigation?', ex.related],
    ['Is anything unusual?', ex.unusual],
    ['Why this lead was followed', f.pivotReason || f.pivotTrigger || null],
    ['Is there anything else worth investigating?', ex.pivot]
  ];
  for (const [q, a] of blocks) {
    if (!a) continue;
    const b = document.createElement('div');
    b.className = 'ex-block';
    b.innerHTML = `<div class="ex-q">${q}</div><div class="ex-a"></div>`;
    b.querySelector('.ex-a').textContent = a;
    d.appendChild(b);
  }

  if (f.pivots && f.pivots.length) {
    const pv = document.createElement('div');
    pv.className = 'pivot-results';
    for (const p of f.pivots) {
      const item = document.createElement('div');
      item.className = 'pivot-item' + (p.outcome === 'failed' || p.kind === 'lookup-failed' ? ' failed' : '');
      const label = document.createElement('div');
      label.className = 'pivot-label';
      const OUTCOME_LABELS = {
        failed: 'lookup failed', 'no-findings': 'lookup succeeded, nothing relevant',
        'limit-reached': 'investigation limit reached', unsupported: 'unsupported lookup',
        analysis: 'local analysis', findings: 'evidence returned'
      };
      const ol = OUTCOME_LABELS[p.outcome];
      label.textContent = (p.label || p.kind) + (ol ? ' · ' + ol : '');
      const body = document.createElement('div');
      body.className = 'pivot-body';
      body.textContent = p.outcome === 'no-findings' ? (p.note || 'The source answered but returned nothing relevant.') : pivotSummary(p);
      const src = document.createElement('div');
      src.className = 'pivot-source';
      src.textContent = 'Source: ' + (p.source || 'extension analysis');
      item.appendChild(label); item.appendChild(body); item.appendChild(src);
      pv.appendChild(item);
    }
    d.appendChild(pv);
  }

  // Raw evidence summary. Full source material opens in the viewer.
  const raw = document.createElement('div');
  raw.className = 'ex-block';
  raw.innerHTML = '<div class="ex-q">Original evidence</div>';
  const pre = document.createElement('div');
  pre.className = 'raw-evidence';
  const evidence = {
    observedValue: displayValue(f),
    source: f.source,
    capturedAt: f.capturedAt,
    occurrences: f.occurrences || 1,
    ...(f.sensitivity && f.sensitivity.class !== 'unknown' ? { sensitivity: f.sensitivity } : {}),
    ...(f.raw ? { technicalDetail: f.raw } : {})
  };
  pre.textContent = JSON.stringify(evidence, null, 2);
  raw.appendChild(pre);

  const bar = document.createElement('div');
  bar.className = 'ev-toolbar';
  if (f.secretValue) {
    const rev = document.createElement('button');
    rev.className = 'btn ghost copy-btn';
    const isRevealed = revealed.has(f.id);
    rev.textContent = isRevealed ? 'Protect value' : 'Reveal value (this session only)';
    rev.onclick = ev => {
      ev.stopPropagation();
      if (revealed.has(f.id)) revealed.delete(f.id); else revealed.add(f.id);
      renderFindings();
    };
    bar.appendChild(rev);
  }
  const open = document.createElement('button');
  open.className = 'btn ghost copy-btn';
  open.textContent = 'Open evidence viewer';
  open.onclick = ev => { ev.stopPropagation(); openViewer(f); };
  const copy = document.createElement('button');
  copy.className = 'btn ghost copy-btn';
  copy.textContent = 'Copy finding';
  copy.onclick = ev => {
    ev.stopPropagation();
    navigator.clipboard.writeText(JSON.stringify(evidence, null, 2)).then(() => { copy.textContent = 'Copied'; setTimeout(() => copy.textContent = 'Copy finding', 1200); });
  };
  bar.appendChild(open); bar.appendChild(copy);
  raw.appendChild(bar);
  d.appendChild(raw);

  return d;
}

function pivotSummary(p) {
  switch (p.kind) {
    case 'rdap-ip':
      return `Network: ${p.name || p.handle || 'unnamed'}${p.type ? ' (' + p.type + ')' : ''}${p.country ? ', ' + p.country : ''}. ` +
        (p.entities?.length ? 'Entities: ' + p.entities.map(e => e.name || e.handle).filter(Boolean).join(', ') + '. ' : '') +
        'Public registration only; it describes the network operator, not a person.';
    case 'rdap-domain':
      return `${p.domain}${p.registrar ? ' registered through ' + p.registrar : ''}. ` +
        (p.events?.length ? 'Events: ' + p.events.map(e => `${e.action} ${String(e.date || '').slice(0, 10)}`).join('; ') + '. ' : '') +
        (p.nameservers?.length ? 'Nameservers: ' + p.nameservers.join(', ') : '');
    case 'dns':
      return p.addresses ? `A records: ${p.addresses.join(', ') || 'none'}` : `Reverse DNS: ${(p.ptrNames || []).join(', ') || 'no PTR record'}`;
    case 'cert-transparency':
      return `${p.totalRecords} certificate record(s). Names seen: ${(p.names || []).slice(0, 8).join(', ')}${p.names?.length > 8 ? '...' : ''}. ` +
        (p.earliest ? `First certificate ${String(p.earliest).slice(0, 10)}.` : '');
    case 'archive':
      return `${(p.captures || []).length} archived capture(s): ${(p.captures || []).map(c => c.timestamp).join(', ')}`;
    case 'timestamp':
      return `${p.unix} (${p.unit || 's'}) = ${p.utc} · ${p.eastern}. ${p.note || ''}`;
    case 'cross-record':
      return `${p.note} ${(p.occurrences || []).map(o => o.url + (o.fieldPath ? ' · ' + o.fieldPath : '')).join(' | ')}`;
    case 'email-context':
      return p.contextAssessment || '';
    case 'depth-limit':
      return p.note || 'Pivot chain stopped at the configured depth.';
    case 'lookup-failed':
      return `The follow-up lookup could not be completed: ${p.error}. This is reported as a gap, not replaced with assumed data.`;
    case 'limit-reached':
      return `This lookup did not run: ${p.error || p.note || 'the investigation limit was reached'}.`;
    case 'unsupported':
      return p.note || 'No supported automated follow-up exists for this finding.';
    case 'account-id-comparison':
      return p.note || '';
    default:
      return JSON.stringify(p).slice(0, 600);
  }
}

// ---------- evidence viewer ----------
let viewerReturn = null;
let viewerHighlight = null;

function openViewer(f, highlightOverride) {
  viewerReturn = f;
  viewerHighlight = highlightOverride || null;
  const v = $('#viewer');
  v.classList.remove('hidden');
  $('#viewerKind').textContent = f.resourceKind ? f.resourceKind.replace(/-/g, ' ') : f.type;
  $('#viewerTitle').textContent = typeof f.value === 'string' ? f.value : JSON.stringify(f.value);
  $('#viewerTitle').title = $('#viewerTitle').textContent;
  const body = $('#viewerBody');
  body.innerHTML = '';
  const notice = $('#viewerNotice');
  notice.classList.add('hidden');
  notice.textContent = '';

  if (f.guarded) {
    notice.classList.remove('hidden');
    notice.textContent = 'This looks like a state-changing endpoint (logout, deletion, or account action). It will not be opened or executed. You are viewing the captured evidence only.';
  } else if (f.resourceKind === 'referenced-url' || f.observedVia === 'source-reference') {
    notice.classList.remove('hidden');
    notice.textContent = 'This address was referenced in source material but was not requested during the scan.';
  }

  if (f.type === 'websocket') { renderWebsocketEvidence(f, body); return; }
  if (f.type === 'site-config') { renderConfigEvidence(f, body); return; }
  // Findings that were followed up (or attempted) get the pivot evidence
  // view: value first, then explanation, reason, relationship, follow-up
  // results, and only then the original source material.
  if (f.pivotAssessment || (f.pivots && f.pivots.length)) { renderPivotEvidence(f, body); return; }
  if (f.source?.requestId) { renderRequestEvidence(f, body); return; }
  if (f.source?.scriptIndex !== undefined && f.source?.scriptIndex !== null) { renderInlineScript(f, body); return; }
  renderGenericEvidence(f, body);
}

// Pivot evidence view. Order is fixed by the investigation contract:
//   1. the actual discovered value
//   2. short explanation
//   3. why it was identified as a pivot
//   4. the investigative relationship the evidence establishes
//   5. the automatic follow-up findings, with a trace per lookup
//   6. the original evidence and source details
function renderPivotEvidence(f, body) {
  const ex = f.explanation || {};

  // 1. The actual discovered value, complete and prominent.
  const val = evSection('What was found');
  const vpre = document.createElement('div');
  vpre.className = 'ev-pre pivot-value';
  vpre.textContent = displayValue(f);
  val.appendChild(vpre);
  const vb = [copyBtn(displayValue(f), 'Copy value'), copyBtn(f.source?.url || '', 'Copy source reference')];
  if (f.secretValue) {
    vb.push([revealed.has(f.id) ? 'Protect value' : 'Reveal value (this session only)', () => {
      if (revealed.has(f.id)) revealed.delete(f.id); else revealed.add(f.id);
      closeViewer(); openViewer(f);
    }]);
  }
  const clickUrl = (typeof f.value === 'string' && /^https?:\/\//.test(f.value)) ? f.value : (f.source?.url || '');
  if (!f.guarded && /^https?:\/\//.test(clickUrl) && f.observedVia !== 'source-reference') vb.push(openUrlBtn(clickUrl));
  val.appendChild(toolbar(vb));
  body.appendChild(val);

  // 2. Short explanation first, built from the actual follow-up records.
  const short = evSection('What this is');
  const shortText = document.createElement('div');
  shortText.className = 'occ-item';
  shortText.textContent = ex.followUp || f.insight || ex.what || 'A lead identified during the scan.';
  short.appendChild(shortText);
  body.appendChild(short);

  // 3. Why it was identified as a pivot. If the designation was not
  // assigned, say so plainly instead of inventing a reason.
  const why = evSection(f.pivotMarked ? 'Why this is a potential pivot' : 'Why this is not marked as a pivot');
  const whyText = document.createElement('div');
  whyText.className = 'occ-item';
  whyText.textContent = f.pivotReason || f.pivotTrigger ||
    (f.pivotMarked
      ? 'Marked as a potential pivot, but no reason was recorded. That is a defect; treat the designation as unverified.'
      : 'No identifiable investigative reason was established, so the potential-pivot designation was not assigned. The follow-up records below are kept for manual review.');
  why.appendChild(whyText);
  if (f.surfacedBy) {
    const prov = document.createElement('div');
    prov.className = 'occ-item';
    prov.textContent = `Surfaced through follow-up research on "${f.surfacedBy.value}"${f.surfacedBy.lookupLabel ? ' (' + f.surfacedBy.lookupLabel + ')' : ''}. It was not observed on the page itself.`;
    why.appendChild(prov);
  }
  body.appendChild(why);

  // 4. Investigative relationship, as a labeled class with its basis and
  // the remaining uncertainty.
  const a = f.pivotAssessment;
  const rel = evSection('Investigative relationship');
  if (a) {
    const chip = document.createElement('span');
    chip.className = 'pv-rel pv-rel-' + (a.connection || 'incomplete');
    chip.textContent = {
      confirmed: 'CONFIRMED CONNECTION', possible: 'POSSIBLE CONNECTION',
      none: 'NO CONNECTION ESTABLISHED', incomplete: 'LOOKUP INCOMPLETE'
    }[a.connection] || String(a.connection).toUpperCase();
    rel.appendChild(chip);
    const basis = document.createElement('div');
    basis.className = 'occ-item';
    basis.textContent = a.basis;
    rel.appendChild(basis);
    if (a.uncertainty) {
      const un = document.createElement('div');
      un.className = 'occ-item';
      un.textContent = 'What remains unknown: ' + a.uncertainty;
      rel.appendChild(un);
    }
  } else {
    rel.appendChild(document.createTextNode('No relationship assessment was recorded for this finding.'));
  }
  body.appendChild(rel);

  // 5. Automatic follow-up findings. Each lookup keeps its full trace:
  // which source was queried, what was searched, when, what came back, and
  // which finding triggered it.
  const fu = evSection('What the follow-up found');
  const results = f.pivots || [];
  if (results.length) {
    for (const p of results) {
      const item = document.createElement('div');
      item.className = 'pivot-item' + (p.outcome === 'failed' || p.kind === 'lookup-failed' ? ' failed' : '');
      const label = document.createElement('div');
      label.className = 'pivot-label';
      const OUTCOME_LABELS = {
        failed: 'lookup failed', 'no-findings': 'lookup succeeded, nothing relevant',
        'limit-reached': 'investigation limit reached', unsupported: 'unsupported lookup',
        analysis: 'local analysis', findings: 'evidence returned'
      };
      label.textContent = (p.label || p.kind) + (OUTCOME_LABELS[p.outcome] ? ' · ' + OUTCOME_LABELS[p.outcome] : '');
      const trace = document.createElement('div');
      trace.className = 'pivot-source';
      const traceBits = [];
      if (p.searched) traceBits.push('Searched: ' + p.searched);
      if (p.at) traceBits.push('Queried: ' + p.at);
      traceBits.push('Source: ' + pivotSourceLabel(p.source));
      trace.textContent = traceBits.join(' · ');
      const pb = document.createElement('div');
      pb.className = 'pivot-body';
      pb.textContent = p.outcome === 'no-findings' ? (p.note || 'The source answered but returned nothing relevant.') : pivotSummary(p);
      item.appendChild(label); item.appendChild(trace); item.appendChild(pb);
      fu.appendChild(item);
    }
    const produced = results.some(p => p.outcome === 'findings');
    const chainedHere = (snapshot?.findings || []).filter(o => o.viaChain === f.id);
    const producedNote = document.createElement('div');
    producedNote.className = 'occ-item';
    producedNote.textContent = chainedHere.length
      ? `This research produced ${chainedHere.length} further lead(s), now listed as their own findings.`
      : produced
        ? 'This research returned evidence but produced no further automated leads.'
        : 'This research produced no further leads.';
    fu.appendChild(producedNote);
  } else {
    fu.appendChild(document.createTextNode('No follow-up lookups were recorded for this finding.'));
  }
  body.appendChild(fu);

  // 6. Original evidence and source details, via the standard renderers
  // into a child container so nothing about the underlying record is lost.
  const orig = evSection('Original evidence and source details');
  const child = document.createElement('div');
  orig.appendChild(child);
  body.appendChild(orig);
  if (f.source?.requestId) renderRequestEvidence(f, child);
  else if (f.source?.scriptIndex !== undefined && f.source?.scriptIndex !== null) renderInlineScript(f, child);
  else renderGenericEvidence(f, child);
}

function pivotSourceLabel(src) {
  if (!src) return 'extension analysis';
  if (src.startsWith('http')) {
    try { return new URL(src).hostname + ' (public source; a lead, not a confirmation)'; } catch { return src; }
  }
  return src;
}

async function renderWebsocketEvidence(f, body) {
  body.innerHTML = '<div class="empty-state">Loading captured channel...</div>';
  const res = await send({ action: 'getWebsocket', tabId: activeTab.id, requestId: f.source.requestId });
  body.innerHTML = '';
  if (!res?.ok) {
    body.appendChild(evSection('Evidence unavailable'))
      .appendChild(document.createTextNode(res?.error || 'The captured channel could not be retrieved.'));
    return;
  }
  const meta = evSection('WebSocket channel');
  meta.appendChild(kvTable([
    ['URL', res.url], ['Opened', res.created ? new Date(res.created * 1000).toISOString() : null],
    ['Frames captured', res.frames.length]
  ]));
  const txt = res.frames.filter(x => !x.data.startsWith('{')).length;
  const structured = res.frames.length - txt;
  const note = document.createElement('div');
  note.className = 'occ-item';
  note.textContent = res.frames.length
    ? `${structured} frame(s) carry structured (JSON-like) messages, ${txt} plain or binary. Not every channel carries investigative data; read the actual frames below.`
    : 'No message frames were captured while monitoring. The connection existed; its traffic was not observed.';
  meta.appendChild(note);
  body.appendChild(meta);
  if (res.frames.length) {
    const fs = evSection(`Captured frames (${res.frames.length})`);
    for (const fr of res.frames) {
      const item = document.createElement('div');
      item.className = 'occ-item';
      const head = document.createElement('div');
      head.className = 'ws-dir ' + fr.direction;
      head.textContent = `${fr.direction === 'sent' ? 'page sent' : 'server sent'} · ${new Date(fr.time * 1000).toISOString().slice(11, 19)}`;
      const data = document.createElement('div');
      data.className = 'ev-pre';
      data.textContent = fr.data;
      item.appendChild(head); item.appendChild(data);
      fs.appendChild(item);
    }
    body.appendChild(fs);
  }
}

async function renderConfigEvidence(f, body) {
  const meta = evSection('Configuration file');
  meta.appendChild(kvTable([
    ['URL', f.source?.url], ['What it is', f.context]
  ]));
  const btns = [copyBtn(f.source?.url || '', 'Copy URL')];
  if (!f.guarded) btns.push(openUrlBtn(f.source?.url));
  meta.appendChild(toolbar(btns));
  body.appendChild(meta);

  const key = f.source?.url?.endsWith('/robots.txt') ? 'robots'
    : f.source?.url?.endsWith('/sitemap.xml') ? 'sitemap' : 'manifest';
  if (f.raw?.directives?.length) {
    const ds = evSection(`Directives (${f.raw.directives.length})`);
    for (const d of f.raw.directives) {
      const item = document.createElement('div');
      item.className = 'occ-item';
      item.textContent = `${d.directive}: ${d.path}`;
      ds.appendChild(item);
    }
    body.appendChild(ds);
  }
  if (f.raw?.locs?.length) {
    const ls = evSection(`Listed addresses (${f.raw.locCount})`);
    for (const l of f.raw.locs) {
      const item = document.createElement('div');
      item.className = 'occ-item';
      item.textContent = l;
      ls.appendChild(item);
    }
    body.appendChild(ls);
  }
  if (f.raw?.manifest) {
    const ms = evSection('Manifest contents');
    ms.appendChild(buildJsonTree(f.raw.manifest, ''));
    body.appendChild(ms);
  }
  const res = await send({ action: 'getConfigBody', tabId: activeTab.id, key });
  if (res?.ok) {
    const bs = evSection('Captured file body');
    bs.appendChild(searchablePre(res.text, viewerHighlight || ''));
    bs.appendChild(toolbar([copyBtn(res.text, 'Copy file body')]));
    body.appendChild(bs);
  }
}

function closeViewer() { $('#viewer').classList.add('hidden'); viewerReturn = null; }
$('#viewerClose').onclick = closeViewer;
$('#viewerBack').onclick = closeViewer;
$('#viewer').addEventListener('click', e => { if (e.target.id === 'viewer') closeViewer(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeViewer(); });

function evSection(title) {
  const s = document.createElement('div');
  s.className = 'ev-section';
  const q = document.createElement('div');
  q.className = 'ev-q';
  q.textContent = title;
  s.appendChild(q);
  return s;
}

function kvTable(pairs) {
  const t = document.createElement('div');
  t.className = 'ev-kv';
  for (const [k, v] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    const kd = document.createElement('div'); kd.className = 'k'; kd.textContent = k;
    if (TERMS[k]) { kd.classList.add('term'); kd.title = TERMS[k]; }
    const vd = document.createElement('div'); vd.className = 'v'; vd.textContent = String(v);
    t.appendChild(kd); t.appendChild(vd);
  }
  return t;
}

function toolbar(buttons) {
  const bar = document.createElement('div');
  bar.className = 'ev-toolbar';
  for (const [label, fn] of buttons) {
    const b = document.createElement('button');
    b.className = 'btn ghost copy-btn';
    b.textContent = label;
    b.onclick = fn;
    bar.appendChild(b);
  }
  return bar;
}

function copyBtn(text, label = 'Copy') {
  return [label, ev => {
    navigator.clipboard.writeText(text).then(() => {
      ev.target.textContent = 'Copied';
      setTimeout(() => ev.target.textContent = label, 1200);
    });
  }];
}

function openUrlBtn(url) {
  return ['Open in new tab', () => chrome.tabs.create({ url, active: false })];
}

async function renderRequestEvidence(f, body) {
  const hl = viewerHighlight || String(f.value);
  body.innerHTML = '<div class="empty-state">Loading captured request...</div>';
  const res = await send({ action: 'getRequestEvidence', tabId: activeTab.id, requestId: f.source.requestId });
  body.innerHTML = '';
  if (!res?.ok) {
    body.appendChild(evSection('Evidence unavailable'))
      .appendChild(document.createTextNode(res?.error || 'The captured request could not be retrieved.'));
    return;
  }
  const r = res.request;

  const overview = evSection('Request');
  overview.appendChild(kvTable([
    ['URL', r.url], ['Method', r.method], ['Status', r.status != null ? r.status + (r.statusText ? ' ' + r.statusText : '') : null],
    ['Resource type', r.type], ['Content type', r.mimeType], ['Served by', r.remoteIP ? r.remoteIP + (r.remotePort ? ':' + r.remotePort : '') : null],
    ['From cache', r.fromCache ? 'yes' : null], ['Initiated by', r.initiator?.type + (r.initiator?.url ? ' at ' + r.initiator.url : '')],
    ['Bytes transferred', r.timing?.bytes], ['Request ID', f.source.requestId],
    ['Redirects', r.redirects?.length ? r.redirects.length + ' redirect(s) recorded' : null],
    ['Load error', r.loadError]
  ]));
  const ob = [];
  ob.push(copyBtn(r.url, 'Copy URL'));
  if (!f.guarded && /^https?:\/\//.test(r.url) && r.method === 'GET') ob.push(openUrlBtn(r.url));
  overview.appendChild(toolbar(ob));
  body.appendChild(overview);

  // Query parameters
  try {
    const u = new URL(r.url);
    if ([...u.searchParams].length) {
      const qs = evSection('Query parameters');
      qs.appendChild(kvTable([...u.searchParams.entries()]));
      body.appendChild(qs);
    }
  } catch { /* unparsable */ }

  if (r.precededBy) {
    const sq = evSection('Observed sequence');
    const txt = document.createElement('div');
    txt.className = 'occ-item';
    txt.textContent = `A ${r.precededBy.kind} on "${r.precededBy.target}" was recorded ${r.precededBy.gapMs}ms before this request${r.precededBy.text ? ` ("${r.precededBy.text}")` : ''}. Timing proximity suggests a connection; it does not prove the interaction caused the request.`;
    sq.appendChild(txt);
    body.appendChild(sq);
  }

  if (r.imageMeta) {
    const im = evSection('Image metadata');
    if (r.imageMeta.fields?.length) {
      im.appendChild(kvTable(r.imageMeta.fields.map(x => [x.key, x.value])));
    }
    if (r.imageMeta.gps) {
      im.appendChild(kvTable([['GPS coordinates', `${r.imageMeta.gps.lat.toFixed(5)}, ${r.imageMeta.gps.lon.toFixed(5)}`]]));
    }
    if (!r.imageMeta.fields?.length && !r.imageMeta.gps) {
      im.appendChild(document.createTextNode(r.imageMeta.note || 'No metadata was found in the inspected resource.'));
    }
    body.appendChild(im);
  }

  if (r.sourcemap) {
    const sm = evSection('Source map');
    const rec = r.sourcemap;
    if (rec.error) {
      sm.appendChild(document.createTextNode(`The script declares a source map, but it could not be retrieved: ${rec.error}. Only the reference was discovered; no source was recovered.`));
    } else if (rec.recovered) {
      sm.appendChild(document.createTextNode(`The map embeds the original source for ${rec.sourcesContentCount} file(s). Original filenames:`));
      const ls = document.createElement('div');
      for (const name of rec.sources.slice(0, 50)) {
        const it = document.createElement('div'); it.className = 'occ-item'; it.textContent = name; ls.appendChild(it);
      }
      sm.appendChild(ls);
      const vb = document.createElement('button');
      vb.className = 'btn ghost copy-btn';
      vb.textContent = 'Open recovered sources';
      vb.onclick = () => renderSourceMapSources(rec);
      sm.appendChild(vb);
    } else {
      sm.appendChild(document.createTextNode(`The map lists ${rec.sources.length} original filename(s) but does not embed their contents. Original source was not recovered.`));
      const ls = document.createElement('div');
      for (const name of rec.sources.slice(0, 50)) {
        const it = document.createElement('div'); it.className = 'occ-item'; it.textContent = name; ls.appendChild(it);
      }
      sm.appendChild(ls);
    }
    body.appendChild(sm);
  }

  if (r.postData) {
    const ps = evSection('Request body (sent by the page)');
    const pre = document.createElement('div'); pre.className = 'ev-pre'; pre.textContent = r.postData;
    ps.appendChild(pre);
    body.appendChild(ps);
  }

  const hh = evSection('Headers');
  hh.appendChild(kvTable(Object.entries(r.requestHeaders || {}).map(([k, v]) => ['req: ' + k, v])));
  hh.appendChild(kvTable(Object.entries(r.responseHeaders || {}).map(([k, v]) => ['res: ' + k, v])));
  body.appendChild(hh);

  // Response body: JSON tree when parseable, searchable text otherwise.
  const bs = evSection('Captured response body');
  if (r.bodyCaptured && r.body) {
    if (r.bodySource === 'evidence-store') {
      const note = document.createElement('div');
      note.className = 'occ-item';
      note.textContent = 'Full body loaded from the local evidence store' + (r.bodyTruncated ? ' (truncated at the collection limit)' : '') + '.';
      bs.appendChild(note);
    }
    const parsed = tryJson(r.body);
    const isCode = f.resourceKind === 'script-file' || f.resourceKind === 'stylesheet'
      || /javascript|ecmascript|text\/css/i.test(r.mimeType || '') || r.type === 'Script' || r.type === 'Stylesheet';
    if (parsed !== null) {
      bs.appendChild(buildJsonTree(parsed, hl));
      bs.appendChild(toolbar([copyBtn(r.body, 'Copy response body')]));
    } else if (isCode) {
      bs.appendChild(buildCodeView(r.body, hl));
      bs.appendChild(toolbar([copyBtn(r.body, 'Copy response body')]));
    } else {
      bs.appendChild(searchablePre(r.body, hl));
      bs.appendChild(toolbar([copyBtn(r.body, 'Copy response body')]));
    }
  } else {
    const why = r.bodyError
      ? `The response body was not accessible: ${r.bodyError}. Chrome does not expose bodies for some cached, redirected, or preflight responses.`
      : 'No response body was captured for this request.';
    bs.appendChild(document.createTextNode(why));
  }
  body.appendChild(bs);
}

async function renderSourceMapSources(rec) {
  const body = $('#viewerBody');
  body.innerHTML = '<div class="empty-state">Loading recovered sources...</div>';
  const res = await send({ action: 'getSourceMap', tabId: activeTab.id, requestId: rec.requestId });
  body.innerHTML = '';
  if (!res?.ok || !res.mapText) {
    body.appendChild(evSection('Unavailable')).appendChild(document.createTextNode(res?.error || 'The map body is no longer in the evidence store.'));
    return;
  }
  let map;
  try { map = JSON.parse(res.mapText); } catch { body.appendChild(evSection('Parse error')).appendChild(document.createTextNode('The stored map is no longer valid JSON.')); return; }
  $('#viewerTitle').textContent = 'Recovered sources: ' + rec.scriptUrl.split('/').pop();
  const sources = map.sources || [];
  const contents = map.sourcesContent || [];
  sources.forEach((name, i) => {
    const content = contents[i];
    if (typeof content !== 'string' || !content) return;
    const sec = evSection(name);
    sec.appendChild(buildCodeView(content, ''));
    sec.appendChild(toolbar([copyBtn(content, 'Copy source')]));
    body.appendChild(sec);
  });
  if (!body.children.length) {
    body.appendChild(evSection('No embedded sources')).appendChild(document.createTextNode('The map lists filenames but embeds no source content.'));
  }
}

function renderInlineScript(f, body) {
  const idx = f.source.scriptIndex;
  body.innerHTML = '<div class="empty-state">Loading captured script...</div>';
  send({ action: 'getInlineScript', tabId: activeTab.id, index: idx }).then(res => {
    body.innerHTML = '';
    if (!res?.ok) {
      body.appendChild(evSection('Evidence unavailable')).appendChild(document.createTextNode(res?.error || 'The script could not be retrieved.'));
      return;
    }
    const meta = evSection('Inline script');
    meta.appendChild(kvTable([['Containing document', res.pageUrl], ['Script index', '#' + idx]]));
    body.appendChild(meta);
    const cs = evSection('Captured source');
    cs.appendChild(buildCodeView(res.code, String(f.value)));
    cs.appendChild(toolbar([copyBtn(res.code, 'Copy script source')]));
    body.appendChild(cs);
  });
}

function renderGenericEvidence(f, body) {
  const meta = evSection('Source');
  meta.appendChild(kvTable([
    ['Observed at', f.source?.url], ['Field', f.source?.fieldPath],
    ['Channel', f.source?.sourceType], ['Captured', f.capturedAt],
    ['Occurrences', f.occurrences || 1]
  ]));

  const clickUrl = (typeof f.value === 'string' && f.value.startsWith('http')) ? f.value : (f.source?.url || '');
  const btns = [copyBtn(displayValue(f), 'Copy value'), copyBtn(f.source?.url || '', 'Copy source reference')];
  if (f.secretValue) {
    btns.push([revealed.has(f.id) ? 'Protect value' : 'Reveal value (this session only)', ev => {
      if (revealed.has(f.id)) revealed.delete(f.id); else revealed.add(f.id);
      closeViewer(); openViewer(f);
    }]);
  }
  if (!f.guarded && /^https?:\/\//.test(clickUrl) && f.observedVia !== 'source-reference') btns.push(openUrlBtn(clickUrl));
  else if (!f.guarded && /^https?:\/\//.test(clickUrl) && f.resourceKind === 'referenced-url') btns.push(['Open referenced address (new tab)', () => chrome.tabs.create({ url: clickUrl, active: false })]);
  meta.appendChild(toolbar(btns));
  body.appendChild(meta);

  if (f.occurrenceSources?.length) {
    const os = evSection(`Occurrences (${f.occurrences || f.occurrenceSources.length})`);
    for (const occ of f.occurrenceSources) {
      const item = document.createElement('div');
      item.className = 'occ-item';
      const u = document.createElement('span'); u.className = 'occ-url'; u.textContent = occ?.url || '(no url)';
      item.appendChild(u);
      if (occ?.fieldPath) item.appendChild(document.createTextNode(' · ' + occ.fieldPath));
      if (occ?.requestId) {
        const b = document.createElement('button');
        b.className = 'btn ghost copy-btn';
        b.textContent = 'Open request';
        b.style.marginLeft = '8px';
        b.onclick = () => { viewerReturn = f; renderRequestEvidence({ ...f, source: occ }, body); window.scrollTo(0, 0); };
        item.appendChild(b);
      }
      os.appendChild(item);
    }
    body.appendChild(os);
  }

  if (f.raw) {
    const rs = evSection('Technical detail');
    const pre = document.createElement('div'); pre.className = 'ev-pre';
    pre.textContent = JSON.stringify(f.raw, null, 2);
    rs.appendChild(pre);
    body.appendChild(rs);
  }
}

function tryJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

// Searchable text block with match highlighting.
function searchablePre(text, highlight) {
  const wrap = document.createElement('div');
  const row = document.createElement('div');
  row.className = 'ev-search-row';
  const input = document.createElement('input');
  input.placeholder = 'Search within this evidence...';
  row.appendChild(input);
  const pre = document.createElement('div');
  pre.className = 'ev-pre';
  const paint = q => {
    pre.textContent = text;
    const needle = q || highlight || '';
    if (needle && text.includes(needle)) highlightIn(pre, needle);
  };
  input.addEventListener('input', () => paint(input.value.trim()));
  paint('');
  wrap.appendChild(row); wrap.appendChild(pre);
  return wrap;
}

// Code viewer: line numbers, search, highlight.
function buildCodeView(code, highlight) {
  const wrap = document.createElement('div');
  const row = document.createElement('div');
  row.className = 'ev-search-row';
  const input = document.createElement('input');
  input.placeholder = 'Search within this file...';
  row.appendChild(input);
  wrap.appendChild(row);

  const view = document.createElement('div');
  view.className = 'code-view';
  const lines = String(code).split('\n');
  const nums = document.createElement('div');
  nums.className = 'code-lines';
  nums.textContent = lines.map((_, i) => i + 1).join('\n');
  const codeEl = document.createElement('div');
  codeEl.className = 'code-body';
  codeEl.textContent = code;
  view.appendChild(nums); view.appendChild(codeEl);

  const paint = q => {
    const needle = q || highlight || '';
    codeEl.querySelectorAll('mark').forEach(m => m.replaceWith(document.createTextNode(m.textContent)));
    codeEl.normalize();
    if (needle && code.includes(needle)) {
      highlightIn(codeEl, needle);
      const first = codeEl.querySelector('mark');
      if (first) first.scrollIntoView({ block: 'center' });
    }
  };
  input.addEventListener('input', () => paint(input.value.trim()));
  paint('');
  wrap.appendChild(view);
  return wrap;
}

function highlightIn(root, needle) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const n of nodes) {
    const idx = n.nodeValue.indexOf(needle);
    if (idx === -1) continue;
    const after = n.splitText(idx);
    after.splitText(needle.length);
    const mark = document.createElement('mark');
    mark.textContent = after.nodeValue;
    after.parentNode.replaceChild(mark, after);
  }
}

// Navigable JSON tree with expand/collapse, per spec section 2.
function buildJsonTree(data, highlight) {
  const wrap = document.createElement('div');
  const row = document.createElement('div');
  row.className = 'ev-search-row';
  const input = document.createElement('input');
  input.placeholder = 'Search fields and values...';
  row.appendChild(input);
  wrap.appendChild(row);

  const tree = document.createElement('div');
  tree.className = 'jtree';

  const makeNode = (key, value, path) => {
    const node = document.createElement('div');
    node.className = 'jt-node';
    const isObj = value !== null && typeof value === 'object';
    const line = document.createElement('div');

    if (isObj) {
      const toggle = document.createElement('span');
      toggle.className = 'jt-toggle';
      toggle.textContent = '▸';
      const keyEl = document.createElement('span');
      if (key !== null) { keyEl.className = 'jt-key'; keyEl.textContent = JSON.stringify(key) + ': '; }
      const summary = document.createElement('span');
      summary.className = 'jt-summary';
      const len = Array.isArray(value) ? value.length : Object.keys(value).length;
      summary.textContent = Array.isArray(value) ? `[${len} item${len === 1 ? '' : 's'}]` : `{${len} field${len === 1 ? '' : 's'}}`;
      line.appendChild(toggle); line.appendChild(keyEl); line.appendChild(summary);
      node.appendChild(line);

      const kids = document.createElement('div');
      kids.style.display = 'none';
      const entries = Array.isArray(value) ? value.map((v, i) => [i, v]) : Object.entries(value);
      for (const [k, v] of entries.slice(0, 500)) {
        kids.appendChild(makeNode(k, v, path ? path + '.' + k : String(k)));
      }
      node.appendChild(kids);
      const open = () => {
        const showing = kids.style.display !== 'none';
        kids.style.display = showing ? 'none' : 'block';
        toggle.textContent = showing ? '▸' : '▾';
      };
      line.onclick = open;
    } else {
      const spacer = document.createElement('span');
      spacer.className = 'jt-toggle';
      line.appendChild(spacer);
      if (key !== null) {
        const keyEl = document.createElement('span');
        keyEl.className = 'jt-key';
        keyEl.textContent = JSON.stringify(key) + ': ';
        line.appendChild(keyEl);
      }
      const valEl = document.createElement('span');
      valEl.className = value === null ? 'jt-null' : typeof value === 'string' ? 'jt-str' : typeof value === 'number' ? 'jt-num' : 'jt-bool';
      valEl.textContent = JSON.stringify(value);
      valEl.title = path;
      line.appendChild(valEl);
      node.appendChild(line);
    }
    return node;
  };

  tree.appendChild(makeNode(null, data, ''));
  wrap.appendChild(tree);

  input.addEventListener('input', () => {
    tree.querySelectorAll('mark').forEach(m => m.replaceWith(document.createTextNode(m.textContent)));
    tree.normalize();
    const q = input.value.trim();
    if (!q) return;
    highlightIn(tree, q);
    // Reveal ancestors of matches.
    tree.querySelectorAll('mark').forEach(m => {
      let p = m.parentNode;
      while (p && p !== tree) {
        if (p.classList?.contains('jt-node')) {
          const kids = p.querySelector(':scope > div[style]');
          const toggle = p.querySelector(':scope > div > .jt-toggle');
          if (kids && kids.style.display === 'none') { kids.style.display = 'block'; if (toggle) toggle.textContent = '▾'; }
        }
        p = p.parentNode;
      }
    });
    const first = tree.querySelector('mark');
    if (first) first.scrollIntoView({ block: 'center' });
  });

  if (highlight && typeof data === 'object') {
    // Pre-expand to the finding's value when present.
    setTimeout(() => {
      const raw = JSON.stringify(highlight).slice(1, -1);
      if (raw && raw.length > 2 && JSON.stringify(data).includes(raw)) {
        highlightIn(tree, raw);
        const first = tree.querySelector('mark');
        if (first) first.scrollIntoView({ block: 'center' });
      }
    }, 0);
  }
  return wrap;
}

// ---------- global evidence search ----------
$('#runSearch').onclick = runEvidenceSearch;
$('#evidenceSearch').addEventListener('keydown', e => { if (e.key === 'Enter') runEvidenceSearch(); });

async function runEvidenceSearch() {
  const q = $('#evidenceSearch').value;
  const mode = $('#searchMode').value;
  const box = $('#searchResults');
  const status = $('#searchStatus');
  box.innerHTML = '';
  if (!q.trim()) { status.textContent = 'Enter something to search for.'; return; }
  status.textContent = 'Searching all captured evidence...';
  const res = await send({ action: 'searchEvidence', tabId: activeTab.id, query: q, mode });
  if (!res?.ok) { status.textContent = res?.error || 'Search failed.'; return; }
  status.textContent = `${res.total} match(es) across ${res.sourcesScanned} captured source(s)` +
    (res.truncated ? ` · display limit of ${res.limit} reached; refine the search to narrow it` : '');
  if (!res.results.length) {
    box.innerHTML = '<div class="empty-state">Not found in inspected evidence. That is a statement about the captured record, not proof of absence everywhere.</div>';
    return;
  }
  for (const r of res.results) {
    box.appendChild(renderSearchResult(r, q));
  }
}

function renderSearchResult(r, query) {
  const wrap = document.createElement('div');
  wrap.className = 'finding';
  const row = document.createElement('div');
  row.className = 'finding-row';
  const kind = document.createElement('span');
  kind.className = 'f-type';
  kind.textContent = r.kind;
  kind.title = 'Where the match lives';
  const label = document.createElement('span');
  label.className = 'f-value';
  label.textContent = r.label;
  label.title = r.label;
  row.appendChild(kind); row.appendChild(label);
  wrap.appendChild(row);
  const snip = document.createElement('div');
  snip.className = 'f-insight';
  snip.textContent = (r.location ? r.location + ' · ' : '') + r.snippet;
  wrap.appendChild(snip);
  row.onclick = () => openSearchResult(r, query);
  return wrap;
}

function openSearchResult(r, query) {
  // Clicking a result opens the exact evidence with the match highlighted.
  if (r.findingId) {
    const f = (snapshot?.findings || []).find(x => x.id === r.findingId);
    if (f) { openViewer(f, query); return; }
  }
  if (r.requestId) {
    const f = (snapshot?.findings || []).find(x => x.source?.requestId === r.requestId);
    if (f) { openViewer(f, query); return; }
    openViewer({
      type: 'request', value: r.label, resourceKind: 'request',
      source: { url: r.label.replace(/^(GET|POST|PUT|DELETE|PATCH) /, ''), requestId: r.requestId },
      guarded: false, observedVia: 'network-traffic'
    }, query);
    return;
  }
  if (r.kind === 'inline-script') {
    openViewer({
      type: 'script-config', value: r.label,
      source: { url: snapshot?.pageData?.url || '', scriptIndex: r.scriptIndex },
      guarded: false
    }, query);
    return;
  }
  // Storage, console, ws frames, config bodies: open the nearest finding or
  // fall back to a textual evidence card built from the match itself.
  const near = (snapshot?.findings || []).find(x =>
    (r.kind === 'config' && x.type === 'site-config' && String(x.source?.url || '') === r.label) ||
    (r.kind === 'ws-frame' && x.type === 'websocket' && r.label.includes(String(x.value).slice(0, 40))) ||
    (r.kind !== 'config' && r.kind !== 'ws-frame' && String(x.source?.url || '') && r.label.includes(String(x.value).slice(0, 40))));
  if (near) { openViewer(near, query); return; }
  openViewer({
    type: r.kind, value: r.label,
    source: { url: r.label, sourceType: 'dom' },
    guarded: false, raw: { match: r.snippet }
  }, query);
}

// ---------- coverage ----------
function renderCoverage() {
  const box = $('#coverageList');
  box.innerHTML = '';
  const c = snapshot?.coverage;
  if (!c) { box.innerHTML = '<div class="empty-state">No scan has run yet.</div>'; return; }

  const items = [];
  items.push(['Debugger attachment', c.debuggerAttached ? 'Attached. Network traffic and responses were captured through the Chrome DevTools Protocol.' : (c.debuggerError || 'Not attached.'), c.debuggerAttached ? 'ok' : 'bad']);
  items.push(['Response bodies', `${c.bodiesCaptured} captured${c.bodiesRecoveredAtFinalization ? ` (${c.bodiesRecoveredAtFinalization} recovered during finalization)` : ''}, ${c.bodiesFailed} unavailable (Chrome restricts bodies for some responses, including cross-origin preflights, cached entries, and some redirects), ${c.bodiesSkippedCap || 0} over the capture cap, ${c.bodiesSkippedType || 0} skipped as binary or non-text resources, ${c.bodiesTruncated || 0} truncated at the size limit${c.pendingBodiesUnretrieved ? `, ${c.pendingBodiesUnretrieved} still in flight when the collection window closed and not retrievable within the processing deadline` : ''}. Truncated or skipped bodies are never described as fully inspected; the request records (URL, method, status, headers) are always preserved.`, (c.bodiesFailed || c.bodiesSkippedCap || c.pendingBodiesUnretrieved) ? 'warn' : 'ok']);
  if (c.bodySkippedList?.length) items.push(['Skipped body detail', c.bodySkippedList.map(x => `${x.url}: ${x.reason}`).join(' | '), 'warn']);
  if (c.processingTimedOut) items.push(['Processing deadline', `Finalization exceeded the bounded processing deadline. Everything processed up to that point was kept; anything still pending is disclosed here rather than presented as complete.`, 'warn']);
  items.push(['Findings limits', c.findingsExcluded ? `${c.findingsExcluded} finding(s) were excluded by the per-category collection cap. Sample: ${(c.findingsExcludedSample || []).map(x => x.type + ' in ' + x.category).join('; ')}` : 'No findings were excluded by collection limits.', c.findingsExcluded ? 'warn' : 'ok']);
  if (c.occurrenceCap) items.push(['Occurrence tracking', `${c.occurrenceCap} duplicate occurrence source(s) beyond the per-finding occurrence cap were counted but not individually listed.`, 'warn']);
  if (c.consoleDropped) items.push(['Console diagnostics', `${c.consoleDropped} console message(s) beyond the capture cap were not retained.`, 'warn']);
  items.push(['Page structure inspection', c.pageInspected ? 'DOM, comments, hidden fields, metadata, structured data, forms, and storage were inspected.' : (c.pageErrors.join(' ') || 'Not performed.'), c.pageInspected ? 'ok' : 'bad']);
  items.push(['Cookies', c.cookieError ? 'Cookie read failed: ' + c.cookieError : `${c.cookiesRead} cookie(s) read. Values are shown in full; they belong to your own browser session.`, c.cookieError ? 'warn' : 'ok']);
  items.push(['Structured field index', `${c.fieldsIndexed || 0} field(s) indexed for search${c.fieldsIndexSkipped ? `, ${c.fieldsIndexSkipped} beyond the index cap` : ''}.`, c.fieldsIndexSkipped ? 'warn' : 'ok']);
  items.push(['Image metadata', `${c.imagesChecked || 0} image(s) inspected, ${c.imagesWithMetadata || 0} carrying embedded metadata.`, 'ok']);
  items.push(['Source maps', `${c.sourcemapsFound || 0} reference(s) found, ${c.sourcemapsRecovered || 0} with original source recovered, ${c.sourcemapsFailed || 0} fetch failure(s).`, c.sourcemapsFailed ? 'warn' : 'ok']);
  items.push(['Site configuration checks', `${c.configChecked || 0} standard file(s) checked${c.configFailed?.length ? `, ${c.configFailed.length} unreachable` : ''}.`, c.configFailed?.length ? 'warn' : 'ok']);
  items.push(['Page observation', c.observerError ? c.observerError : `${c.mutationsRecorded || 0} page change(s) and ${c.interactionsRecorded || 0} interaction(s) recorded while monitoring${c.mutationsDropped ? `, ${c.mutationsDropped} change(s) beyond the record cap` : ''}.`, c.observerError ? 'warn' : 'ok']);
  items.push(['Frames', c.framesInaccessible ? `${c.framesInaccessible} cross-origin frame(s) could not be inspected. Their network traffic is still captured.` : 'No inaccessible frames detected.', c.framesInaccessible ? 'warn' : 'ok']);
  if (snapshot?.pageData?.indexedDbError) items.push(['IndexedDB', snapshot.pageData.indexedDbError, 'warn']);
  if (snapshot?.pageData?.limitations?.length) items.push(['Page inspection limitations', snapshot.pageData.limitations.join(' '), 'warn']);
  items.push(['Public-source pivots', c.pivotBudgetHit ? 'Pivot request budget reached. Remaining leads were listed for manual follow-up instead of being silently dropped.' : 'Completed within the request budget.', c.pivotBudgetHit ? 'warn' : 'ok']);
  if (snapshot?.detachReason) items.push(['Monitoring session', snapshot.detachReason, 'warn']);
  for (const e of snapshot?.errors || []) items.push(['Error', e, 'bad']);

  for (const [k, v, cls] of items) {
    const el = document.createElement('div');
    el.className = 'cov-item ' + cls;
    el.innerHTML = `<div class="cov-k"></div><div class="cov-v"></div>`;
    el.querySelector('.cov-k').textContent = k;
    el.querySelector('.cov-v').textContent = v;
    box.appendChild(el);
  }
}

// ---------- export ----------
$('#exportJson').onclick = async () => {
  if (!snapshot?.findings?.length) { $('#exportStatus').textContent = 'Nothing to export yet.'; return; }
  const payload = buildExport();
  download('clockedf12-investigation.json', JSON.stringify(payload, null, 2), 'application/json');
  $('#exportStatus').textContent = 'JSON export downloaded. Usable secrets are masked; field names, sources, and value lengths are preserved.';
};

$('#exportReport').onclick = async () => {
  if (!snapshot?.findings?.length) { $('#exportStatus').textContent = 'Nothing to export yet.'; return; }
  download('clockedf12-evidence-report.txt', buildReport(), 'text/plain');
  $('#exportStatus').textContent = 'Evidence report downloaded. Usable secrets are masked; field names, sources, and value lengths are preserved.';
};

function buildExport() {
  const observations = snapshot.findings.filter(f => f.source?.sourceType !== 'public-source');
  const followUp = snapshot.findings.filter(f => f.source?.sourceType === 'public-source');
  return {
    tool: 'CLOCKEDF12',
    version: '1.6.0',
    scanId: snapshot.scanId || null,
    exportedAt: new Date().toISOString(),
    website: snapshot.pageData?.url || null,
    investigationTargets: snapshot.targets || [],
    status: snapshot.status,
    startedAt: snapshot.startedAt, stoppedAt: snapshot.stoppedAt,
    coverageAndLimitations: snapshot.coverage,
    errors: snapshot.errors,
    originalObservations: observations.map(scrubForExport),
    publicSourceFollowUp: followUp.map(scrubForExport),
    note: 'Values that function as usable authentication secrets (passwords, session tokens, signing keys, authentication headers) are masked in this export by policy: the field name, source, type, value length, and edge characters are preserved so every finding stays identifiable, but the export cannot be used to lift account credentials. Reveal is possible only inside the live extension session. Captured data stayed in this browser. The only outbound traffic beyond the website you scanned was the public-source follow-up research listed per finding: those lookups sent the queried identifier (a domain, IP address, or page URL) to Google DNS, rdap.org, crt.sh, or the Wayback Machine. Nothing was sent to The OSINT Vault or to any other server operated by the publisher.'
  };
}

// --- export redaction ------------------------------------------------------
// Ordinary exports must not be usable as a credential collection. Findings
// keep their field names, sources, types, value lengths, and edge characters;
// the usable middle of every authentication secret is masked.
const SENSITIVE_HEADER_RE = /^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token|x-xsrf-token|api-key|apikey|x-api-secret)$/i;
const SENSITIVE_FIELD_RE = /(pass(word|wd)?|pwd|secret|private[-_]?key|api[-_]?key|access[-_]?key|session[-_]?id|auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|csrf|xsrf|authorization|bearer)/i;
const JWT_RE = /eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}/g;

function redactHeaders(headers) {
  if (!headers || typeof headers !== 'object') return headers;
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_HEADER_RE.test(k) ? maskOf(v) : v;
  }
  return out;
}

function redactText(text) {
  if (!text || typeof text !== 'string') return text;
  // JWTs are bearer credentials wherever they appear.
  const t = text.replace(JWT_RE, m => maskOf(m));
  // Structured records: mask the values of credential-named fields.
  try {
    const obj = JSON.parse(t);
    let changed = false;
    const walk = (o) => {
      if (Array.isArray(o)) { o.forEach(walk); return; }
      if (o && typeof o === 'object') {
        for (const k of Object.keys(o)) {
          if (typeof o[k] === 'string' && o[k].length >= 4 && SENSITIVE_FIELD_RE.test(k)) { o[k] = maskOf(o[k]); changed = true; }
          else walk(o[k]);
        }
      }
    };
    walk(obj);
    if (changed) return JSON.stringify(obj);
    return t;
  } catch { /* not JSON */ }
  // Form-style key=value text (POST bodies, query strings, frame payloads).
  return t.replace(/([A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|session|auth|api[-_]?key|access[-_]?key)[A-Za-z0-9_.\-]*)(\s*[=:]\s*)("?)([^\s"&]{4,})/gi,
    (m, k, eq, q, v) => k + eq + q + maskOf(v));
}

function scrubForExport(f) {
  const out = { ...f };
  delete out.explanation;
  // Usable secrets never enter ordinary exports. The masked display value
  // stays; the full in-session value does not.
  if (out.secretValue) {
    delete out.secretValue;
    out.secretProtected = true;
  }
  // Raw technical material can carry the same secrets: authentication
  // headers, POST bodies, WebSocket payloads. Mask them the same way while
  // keeping the structure, names, lengths, and edge characters that make
  // the finding identifiable.
  if (out.raw && typeof out.raw === 'object') {
    const raw = { ...out.raw };
    if (raw.headers) raw.headers = redactHeaders(raw.headers);
    if (raw.responseHeaders) raw.responseHeaders = redactHeaders(raw.responseHeaders);
    if (raw.postData) raw.postData = redactText(raw.postData);
    if (Array.isArray(raw.frames)) raw.frames = raw.frames.map(fr => ({ ...fr, data: redactText(fr.data) }));
    out.raw = raw;
  }
  return out;
}

function buildReport() {
  const lines = [];
  const hr = '-'.repeat(72);
  lines.push('CLOCKEDF12 EVIDENCE REPORT');
  lines.push('The OSINT Vault · theosintvault.io');
  lines.push(hr);
  lines.push(`Website:           ${snapshot.pageData?.url || '(unknown)'}`);
  lines.push(`Targets:           ${(snapshot.targets || []).map(t => t.raw).join('; ') || '(none entered)'}`);
  lines.push(`Status:            ${STATE_LABELS[snapshot.status] || snapshot.status}`);
  lines.push(`Started:           ${snapshot.startedAt || ''}`);
  lines.push(`Stopped:           ${snapshot.stoppedAt || ''}`);
  lines.push(`Findings:          ${snapshot.findings.length}`);
  lines.push(hr);
  lines.push('COVERAGE AND LIMITATIONS');
  const c = snapshot.coverage || {};
  lines.push(`  Debugger attached:        ${!!c.debuggerAttached}`);
  lines.push(`  Response bodies:          ${c.bodiesCaptured} captured / ${c.bodiesFailed} unavailable / ${c.bodiesSkippedCap || 0} over cap / ${c.bodiesSkippedType || 0} non-text / ${c.bodiesTruncated || 0} truncated`);
  lines.push(`  Findings excluded by cap: ${c.findingsExcluded || 0}`);
  lines.push(`  Page structure inspected: ${!!c.pageInspected}`);
  lines.push(`  Cookies read:             ${c.cookiesRead ?? 0}`);
  lines.push(`  Fields indexed:           ${c.fieldsIndexed ?? 0}`);
  lines.push(`  Images with metadata:     ${c.imagesWithMetadata ?? 0} of ${c.imagesChecked ?? 0} checked`);
  lines.push(`  Source maps recovered:    ${c.sourcemapsRecovered ?? 0} of ${c.sourcemapsFound ?? 0} found`);
  lines.push(`  Page changes observed:    ${c.mutationsRecorded ?? 0}`);
  lines.push(`  Inaccessible frames:      ${c.framesInaccessible ?? 0}`);
  if (c.pivotBudgetHit) lines.push('  Pivot budget:             reached (remaining leads require manual follow-up)');
  for (const e of snapshot.errors || []) lines.push(`  Error: ${e}`);
  lines.push(hr);

  const rank = { direct: 0, potential: 1, unknown: 2, unrelated: 3 };
  const sorted = [...snapshot.findings].sort((a, b) => (rank[a.relevance?.level || 'unknown'] - rank[b.relevance?.level || 'unknown']));

  let currentCat = '';
  for (const f of sorted) {
    const catLabel = (CATEGORIES.find(c0 => c0[0] === f.category) || [f.category, f.category])[1];
    if (catLabel !== currentCat) { currentCat = catLabel; lines.push('', currentCat.toUpperCase(), hr); }
    const rel = { direct: 'DIRECTLY RELATED (textual match)', potential: 'POTENTIALLY RELATED', unrelated: 'UNRELATED', unknown: 'CANNOT DETERMINE' }[f.relevance?.level || 'unknown'];
    lines.push(`[${f.type}] ${String(f.value).slice(0, 200)}`);
    if (f.sensitivity && f.sensitivity.class !== 'unknown') lines.push(`  Sensitivity: ${f.sensitivity.class} · ${f.sensitivity.reason}${f.secretValue ? ' (value masked by policy)' : ''}`);
    lines.push(`  Priority: ${(PRIORITY_LABELS[f.priority?.level] || 'UNDETERMINED')} · ${f.priority?.reason || ''}`);
    lines.push(`  Relationship: ${rel} · ${f.relevance?.reason || ''}`);
    lines.push(`  Source: ${f.source?.url || ''}${f.source?.fieldPath ? ' · field ' + f.source.fieldPath : ''}`);
    lines.push(`  Captured: ${f.capturedAt}${f.occurrences > 1 ? ' · seen ' + f.occurrences + ' times' : ''}`);
    if (f.pivotMarked) lines.push(`  POTENTIAL PIVOT FOUND${f.pivotReason ? ': ' + f.pivotReason : ''}`);
    for (const p of f.pivots || []) {
      if (p.kind === 'lookup-failed') { lines.push(`    ! ${p.label}: lookup failed (${p.error})`); continue; }
      lines.push(`    > ${p.label}: ${pivotSummary(p).replace(/\n/g, ' ').slice(0, 240)}`);
      if (p.source) lines.push(`      Source: ${p.source}`);
    }
    lines.push('');
  }
  lines.push(hr);
  lines.push('Usable authentication secrets are masked in this report by policy; field names, sources, and value lengths are preserved.');
  lines.push('Original browser observations and public-source follow-up are distinguished per finding.');
  return lines.join('\n');
}

function download(name, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

init();
