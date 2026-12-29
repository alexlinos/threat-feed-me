// CSRF protection: when Basic auth is on, every mutating fetch must carry
// X-Requested-With: XMLHttpRequest so the server can distinguish same-origin
// dashboard JS from a cross-site form/script (browsers do not auto-set this
// header cross-origin).
// opts defaults: a GET caller has no options to pass, and omitting the
// argument used to throw synchronously here — before any promise existed, so
// the caller's .catch() never ran and the UI hung on its loading state.
// A network failure (server restarting, upgrading, unreachable) RESOLVES to a
// synthetic response instead of rejecting. Callers already branch on r.ok and
// show j.detail, so the message lands in their alert or status line; the
// rejection used to be silent in about twenty callers that had no catch.
const SERVER_UNREACHABLE = 'The server isn’t answering (restarting or upgrading?)';
function apiFetch(url, opts = {}) {
    const h = opts.headers || {};
    opts.headers = Object.assign(h, {'X-Requested-With': 'XMLHttpRequest'});
    return fetch(url, opts).catch(() => ({
        ok: false, status: 0,
        json: async () => ({detail: SERVER_UNREACHABLE}),
        text: async () => '',
    }));
}

// Refresh the page after a mutation. NOT location.reload(): Firefox restores
// form field values (including the file input) across a reload, so a form
// that was just submitted comes back still populated, looking like the
// action didn't take. Reset the forms, then navigate fresh.
// The dashboard's view lives in the URL hash, and a navigation to the same
// URL plus a hash is a fragment jump, not a reload — so the view rides
// across in sessionStorage and the inline script in dashboard.html restores it.
function reloadPage() {
    document.querySelectorAll('form').forEach(f => f.reset());
    const view = document.documentElement.getAttribute('data-view');
    if (view) { try { sessionStorage.setItem('tfm.return', view); } catch (e) {} }
    location.replace(location.pathname + location.search);
}

function copyUrl(btn) {
    const url = btn.parentElement.querySelector('.url-box').value;
    const done = () => { const t = btn.textContent; btn.textContent = 'Copied!';
        btn.classList.add('ok'); setTimeout(() => { btn.textContent = t; btn.classList.remove('ok'); }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(done).catch(() => fallback(url, done));
    } else { fallback(url, done); }
}
function fallback(url, done) {
    const ta = document.createElement('textarea'); ta.value = url; document.body.appendChild(ta);
    ta.select(); try { document.execCommand('copy'); done(); } catch (e) {} document.body.removeChild(ta);
}
// A 422's detail is a list of {loc, msg}; show the messages, not [object Object].
function detailText(d) {
    return Array.isArray(d) ? d.map(e => (e.loc ? e.loc[e.loc.length - 1] + ': ' : '') + e.msg).join('; ') : d;
}
// Submit once: the button stays disabled until the request settles. Three
// quick clicks on Add feed sent three POSTs, and two concurrent adds of a new
// name both succeeded (QA, 2026-09-27).
function guardSubmit(handler) {
    return async function (e) {
        e.preventDefault();
        const btn = e.submitter || (e.target && e.target.querySelector('[type=submit], button:not([type])'));
        if (btn && btn.disabled) return false;
        if (btn) btn.disabled = true;
        try { await handler(e); } finally { if (btn) btn.disabled = false; }
        return false;
    };
}
const addWl = guardSubmit(async function (e) {
    e.preventDefault();
    if (!document.getElementById('wl-reason-code').value) {
        alert('Choose a reason. Only "False positive" lowers the reporting feeds\' reputation.');
        return false;
    }
    const body = {
        ip: document.getElementById('wl-ip').value.trim(),
        feed_name: document.getElementById('wl-feed').value,
        reason_code: document.getElementById('wl-reason-code').value,
        reason: document.getElementById('wl-reason').value.trim(),
        added_by: document.getElementById('wl-by').value.trim() || 'dashboard',
    };
    const r = await apiFetch('/api/whitelist', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.success !== false) { reloadPage(); }
    else { alert('Could not add: ' + (j.message || detailText(j.detail) || r.status)); }
    return false;
});
async function removeWl(ip, feed) {
    const scopeLabel = feed === '*' ? 'all tiers' : feed.startsWith('tier:') ? feed.split(':')[1] + ' only' : feed;
    if (!confirm('Remove whitelist entry for ' + ip + ' (' + scopeLabel + ')?')) return;
    const r = await apiFetch('/api/whitelist?ip=' + encodeURIComponent(ip) + '&feed=' + encodeURIComponent(feed), {method: 'DELETE'});
    if (r.ok) { reloadPage(); }
    else { const j = await r.json().catch(() => ({})); alert('Could not remove: ' + (detailText(j.detail) || r.status)); }
}

// ---- Never-block (issue #19): the operator's hard exclusion list ----
// Distinct from the whitelist: no scope, no expiry, never a false positive.
const addNb = guardSubmit(async function (e) {
    e.preventDefault();
    const body = {
        value: document.getElementById('nb-value').value.trim(),
        reason: document.getElementById('nb-reason').value.trim(),
        added_by: document.getElementById('nb-by').value.trim() || 'dashboard',
    };
    const r = await apiFetch('/api/never-block', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.success !== false) { reloadPage(); }
    else { alert('Could not add: ' + (j.message || detailText(j.detail) || r.status)); }
    return false;
});
async function removeNb(value) {
    if (!confirm('Remove never-block entry for ' + value + '? It may be emitted again.')) return;
    const r = await apiFetch('/api/never-block?value=' + encodeURIComponent(value), {method: 'DELETE'});
    if (r.ok) { reloadPage(); }
    else { const j = await r.json().catch(() => ({})); alert('Could not remove: ' + (detailText(j.detail) || r.status)); }
}

// ---- Feeds ----
const addFeed = guardSubmit(async function (e) {
    e.preventDefault();
    // NaN check, not ||: parseFloat('0') is falsy, and an explicit weight of
    // 0 (neutralize a feed without disabling it) must not turn into 0.5.
    const w = parseFloat(document.getElementById('f-weight').value);
    const body = {
        name: document.getElementById('f-name').value.trim(),
        url: document.getElementById('f-url').value.trim(),
        feed_type: document.getElementById('f-type').value,
        weight: isNaN(w) ? 1.0 : w,
        indicator_kind: document.getElementById('f-kind').value,
        format: document.getElementById('f-format').value,
        include_ipv6: document.getElementById('f-kind').value === 'ip' && !!(document.getElementById('f-ipv6') && document.getElementById('f-ipv6').checked),
    };
    // A keyed TAXII feed gets its own TFM_FEED_<NAME> variable (the only kind
    // of custom key the server accepts, credentials.py); Set key fills it in.
    if (body.format === 'taxii21' && document.getElementById('f-needs-key').checked) {
        body.auth_env = 'TFM_FEED_' + body.name.toUpperCase().replace(/[^A-Z0-9]/g, '_');
    }
    const post = () => apiFetch('/api/feeds', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    let r = await post();
    let j = await r.json().catch(() => ({}));
    if (r.status === 409 && confirm((j.detail || 'A feed with this name exists.') + '\n\nReplace it?')) {
        body.overwrite = true;
        r = await post();
        j = await r.json().catch(() => ({}));
    }
    if (r.ok && j.success !== false) { reloadPage(); }
    else if (r.status !== 409) { alert('Could not add feed: ' + (j.message || detailText(j.detail) || r.status)); }
    return false;
});
const uploadFeed = guardSubmit(async function (e) {
    e.preventDefault();
    const file = document.getElementById('u-file').files[0];
    if (!file) { alert('Choose a file'); return false; }
    const fd = new FormData();
    fd.append('name', document.getElementById('u-name').value.trim());
    fd.append('weight', document.getElementById('u-weight').value || '1.0');
    fd.append('indicator_kind', document.getElementById('u-kind').value);
    if (document.getElementById('u-kind').value === 'ip' && document.getElementById('u-ipv6') && document.getElementById('u-ipv6').checked) {
        fd.append('include_ipv6', 'true');
    }
    fd.append('file', file);
    const r = await apiFetch('/api/feeds/upload', {method:'POST', body: fd});
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.success !== false) { alert(j.message || 'Uploaded'); reloadPage(); }
    else { alert('Upload failed: ' + (j.message || detailText(j.detail) || r.status)); }
    return false;
});
async function removeFeed(name, btn) {
    if (!confirm('Remove feed "' + name + '"? Existing indicators stay until the next refresh.')) return;
    // Removing rescores the rest, and waits for a running refresh to finish
    // its own rescore first: it can take a minute, so show that it's working.
    const label = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Removing…'; }
    let r = null;
    try { r = await apiFetch('/api/feeds/' + encodeURIComponent(name), {method:'DELETE'}); } catch (e) { /* below */ }
    if (r && r.ok) { reloadPage(); return; }
    if (btn) { btn.disabled = false; btn.textContent = label; }
    const j = r ? await r.json().catch(() => ({})) : {};
    alert('Could not remove feed' + (j.detail ? ': ' + detailText(j.detail) : r ? '' : ' (server not answering)'));
}
// Flip a feed on/off. Update the row's dimmed styling immediately so the
// change is visible without waiting for a full page reload (the row used to
// stay greyed until refresh). Revert the toggle if the server rejects it.
// Links to a folded panel open it: <a href="#integrations" data-open="firewall-howto">.
document.addEventListener('click', e => {
    const a = e.target.closest('a[data-open]');
    const panel = a && document.getElementById(a.dataset.open);
    if (panel) panel.open = true;
});
// Switched-off feeds fold into "you can turn on" and "Retired" per kind. An opened fold stays open
// across the reload that follows a switch, a refresh or a remove.
function toggleOffFeeds(btn, open) {
    if (open === undefined) open = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', String(open));
    document.querySelectorAll('tr[data-off="' + btn.dataset.shelf + '"]').forEach(r => { r.hidden = !open; });
    try { sessionStorage.setItem('tfm.off.' + btn.dataset.shelf, open ? '1' : ''); } catch (e) {}
}
document.querySelectorAll('.off-toggle').forEach(b => {
    let open = false;
    try { open = sessionStorage.getItem('tfm.off.' + b.dataset.shelf) === '1'; } catch (e) {}
    if (open) toggleOffFeeds(b, true);
});
// "Browse N more feeds" links: open those folds and bring the first into view.
// The view switches here, not on the hashchange that follows the click: that
// one scrolls to the top and would undo the scroll below.
function showMoreFeeds() {
    showView('feeds', false);
    const folds = document.querySelectorAll('.off-try');
    folds.forEach(b => toggleOffFeeds(b, true));
    setTimeout(() => { if (folds[0]) folds[0].scrollIntoView({block: 'start'}); }, 0);
}
async function toggleFeed(el, name) {
    const enabled = el.checked;
    const row = el.closest('tr');
    if (row) row.classList.toggle('row-off', !enabled);
    el.disabled = true;
    try {
        const r = await apiFetch('/api/feeds/' + encodeURIComponent(name) + '/enabled?enabled=' + enabled, {method:'POST'});
        if (!r.ok) throw new Error(r.status);
        // The top-bar health count, the "needs attention" flag and the sort
        // are server-rendered: switching a failing feed off left them saying
        // it was still a problem until the next manual reload.
        reloadWhenIdle(document.getElementById('refresh-status'), 300);
    } catch (e) {
        el.checked = !enabled;
        if (row) row.classList.toggle('row-off', enabled);
        alert('Could not ' + (enabled ? 'enable' : 'disable') + ' "' + name + '"');
    } finally {
        el.disabled = false;
    }
}
function feedKindChanged(sel, wrapId) {
    const wrap = document.getElementById(wrapId);
    if (!wrap) return;
    const isIp = sel.value === 'ip';
    wrap.hidden = !isIp;
    if (!isIp) {
        const cb = wrap.querySelector('input[type="checkbox"]');
        if (cb) cb.checked = false;
    }
}
function feedFormatChanged(sel) {
    const taxii = sel.value === 'taxii21';
    document.getElementById('f-key-wrap').hidden = !taxii;
    document.getElementById('f-url').placeholder = taxii
        ? 'https://taxii.example.org/api/collections/<id>/' : 'https://example.com/blocklist.txt';
}
// API keys go through a masked modal. They used to be typed into prompt(),
// which echoes the secret in plain text on screen and in screen shares.
// auth_env may declare several credentials (comma-separated, e.g. HoneyDB's
// id + key): one password field each; Cancel saves nothing.
let keyModalFeed = null;
function setApiKey(name, envVar, taxii) {
    keyModalFeed = name;
    // TAXII servers differ in how they take a key, and the value is sent
    // verbatim as the Authorization header, so say what to paste.
    const hint = document.getElementById('key-modal-hint');
    if (hint) {
        hint.hidden = !taxii;
        hint.textContent = taxii ? 'Paste the whole Authorization header value: "Bearer <token>" for OpenCTI, ' +
            'the API key for MISP, or "Basic <base64 of user:password>".' : '';
    }
    const box = document.getElementById('key-modal-fields');
    box.replaceChildren();
    envVar.split(',').map(v => v.trim()).filter(Boolean).forEach((v, i) => {
        const field = document.createElement('div');
        field.className = 'field';
        const label = document.createElement('label');
        label.htmlFor = 'key-field-' + i;
        label.textContent = v;
        const input = document.createElement('input');
        input.type = 'password'; input.id = 'key-field-' + i;
        input.autocomplete = 'new-password'; input.dataset.var = v;
        field.append(label, input);
        box.append(field);
    });
    document.getElementById('key-modal-title').textContent = 'API key for ' + name;
    openModal('key-modal');
}
function closeKeyModal() {
    document.getElementById('key-modal-fields').replaceChildren();  // never linger in the DOM
    closeModal('key-modal');
    keyModalFeed = null;
}
// A blank field KEEPS its saved value: sending it empty cleared it, so
// updating one of HoneyDB's two credentials silently deleted the other
// (QA, 2026-09-27). Clearing is its own button (clear=true).
async function saveKeyModal(clear) {
    if (!keyModalFeed) return;
    const keys = {};
    document.querySelectorAll('#key-modal-fields input').forEach(i => {
        if (clear) keys[i.dataset.var] = '';
        else if (i.value.trim()) keys[i.dataset.var] = i.value;
    });
    if (clear && !confirm('Clear the saved key(s) for ' + keyModalFeed + '? The feed stops authenticating.')) return;
    if (!Object.keys(keys).length) { closeKeyModal(); return; }   // nothing typed: nothing to change
    const r = await apiFetch('/api/feeds/' + encodeURIComponent(keyModalFeed) + '/api-key', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({keys: keys}),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok) { closeKeyModal(); reloadPage(); }
    else { alert('Could not save key: ' + (detailText(j.detail) || r.status)); }
}

// ---- Modal accessibility: focus in on open, Esc closes, focus returns ----
let _modalOpener = null;
function openModal(id) {
    _modalOpener = document.activeElement;
    const m = document.getElementById(id);
    m.classList.add('open');
    const first = m.querySelector('input, select, textarea, button');
    if (first) first.focus();
}
function closeModal(id) {
    document.getElementById(id).classList.remove('open');
    if (_modalOpener && document.body.contains(_modalOpener)) _modalOpener.focus();
    _modalOpener = null;
}
const _MODAL_CLOSERS = {
    'key-modal': () => closeKeyModal(),
    'unifi-creds-modal': () => closeUnifiCredsModal(),
    'cs-creds-modal': () => closeCsCredsModal(),
    'fp-modal': () => closeFpModal(),
    'wl-modal': () => closeWlModal(),
    'qb-modal': () => qbClose(),
};
// While a modal is open, Esc closes it and Tab stays inside it. Without the
// trap, Tab walked off the dialog into the page behind the overlay, where the
// controls still took focus and the background looked live.
const _MODAL_FOCUSABLE = 'input, select, textarea, button, a[href]';
document.addEventListener('keydown', (e) => {
    const open = document.querySelector('.modal-overlay.open');
    if (!open) return;
    if (e.key === 'Escape') {
        if (_MODAL_CLOSERS[open.id]) { e.preventDefault(); _MODAL_CLOSERS[open.id](); }
        return;
    }
    if (e.key !== 'Tab') return;
    const f = [...open.querySelectorAll(_MODAL_FOCUSABLE)]
        .filter(el => !el.disabled && el.getClientRects().length > 0);
    if (!f.length) { e.preventDefault(); return; }
    const first = f[0], last = f[f.length - 1], a = document.activeElement;
    const inside = open.contains(a);
    if (e.shiftKey) {
        if (!inside || a === first) { e.preventDefault(); last.focus(); }
    } else if (!inside || a === last) { e.preventDefault(); first.focus(); }
});
async function saveInterval() {
    const el = document.getElementById('interval-min');
    const v = parseInt(el.value, 10);
    if (!v || v < 1) { alert('Enter a whole number of minutes (>= 1)'); return; }
    const r = await apiFetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({refresh_interval_minutes: v})});
    if (!r.ok) { const j = await r.json().catch(() => ({})); alert('Could not save: ' + (detailText(j.detail) || r.status)); return; }
    el.defaultValue = el.value;   // saved: no longer an unsaved edit (pageHasUnsavedWork)
    alert('Auto-refresh set to every ' + v + ' min');
}
async function saveRetention() {
    const el = document.getElementById('retention-days');
    const v = parseInt(el.value, 10);
    if (isNaN(v) || v < 0 || v > 3650) { alert('Enter a whole number of days (0-3650; 0 = keep forever)'); return; }
    const r = await apiFetch('/api/settings', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({retention_max_age_days: v})});
    if (!r.ok) { const j = await r.json().catch(() => ({})); alert('Could not save: ' + (detailText(j.detail) || r.status)); return; }
    el.defaultValue = el.value;
    alert(v === 0 ? 'Retention set to keep IPs forever' : 'Retention set to ' + v + ' days');
}
// Remote feed catalog (issue #9): the auto-add policy toggle on the System
// panel. Persisted server-side (survives restarts); OFF sends new catalog
// entries to the feed table as pending instead of adding them.
async function saveCatalogAutoAdd(btn) {
    const el = document.getElementById('catalog-auto-add');
    if (!el) return;
    if (btn) btn.disabled = true;
    const r = await apiFetch('/api/settings/catalog-auto-add', {method:'POST',
        headers:{'Content-Type':'application/json'}, body: JSON.stringify({auto_add: el.checked})});
    if (btn) btn.disabled = false;
    if (!r.ok) { const j = await r.json().catch(() => ({})); alert('Could not save: ' + (detailText(j.detail) || r.status)); return; }
    alert('Catalog auto-add ' + (el.checked ? 'ON: new feeds are added as they ship'
                                             : 'OFF: new feeds await review under Feeds'));
}
async function checkCatalogNow(btn) {
    const statusEl = document.getElementById('catalog-sync-status');
    const origText = btn ? btn.textContent : 'Check now';
    if (btn) { btn.disabled = true; btn.textContent = 'Checking...'; }
    if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Checking remote feed catalog...'; }
    let reloading = false;
    try {
        const r = await apiFetch('/api/catalog/sync', {method: 'POST'});
        const j = r ? await r.json().catch(() => ({})) : {};
        if (!r || !r.ok) {
            if (statusEl) {
                statusEl.textContent = 'Catalog check failed: ' + (detailText(j.detail) || (r ? r.status : 'server not answering'));
            }
            return;
        }
        if (j.status === 'synced') {
            const changed = (j.pending && j.pending.length) || (j.added && j.added.length) || (j.updated && j.updated.length);
            if (changed) {
                if (statusEl) statusEl.textContent = 'Catalog updated to version ' + j.catalog_version + '; reloading...';
                reloading = true;
                reloadPage();
                return;
            }
            if (statusEl) statusEl.textContent = 'Catalog updated to version ' + j.catalog_version + ' (no roster changes).';
        } else if (j.status === 'skipped') {
            if (statusEl) statusEl.textContent = 'Catalog is already up to date (version ' + j.catalog_version + ').';
        } else {
            if (statusEl) statusEl.textContent = 'Catalog check completed (' + (j.reason || j.status) + ').';
        }
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Catalog check failed: server not answering';
    } finally {
        if (!reloading && btn) { btn.disabled = false; btn.textContent = origText; }
    }
}
// One-click review of a pending catalog entry: Add activates it, Dismiss
// tombstones it (a dismissed feed stays gone through future catalog bumps).
async function catalogReview(name, btn, add) {
    if (!add && !confirm('Dismiss catalog feed "' + name + '"? It stays deleted even when the catalog updates.')) return;
    const btns = btn ? btn.parentElement.querySelectorAll('button') : [];
    btns.forEach(b => { b.disabled = true; });
    if (btn) btn.textContent = add ? 'Adding…' : 'Dismissing…';
    let r = null;
    try { r = await apiFetch('/api/catalog/' + encodeURIComponent(name) + (add ? '/add' : '/dismiss'), {method:'POST'}); } catch (e) { /* below */ }
    if (r && r.ok) { reloadPage(); return; }
    btns.forEach(b => { b.disabled = false; });
    if (btn) btn.textContent = add ? 'Add' : 'Dismiss';
    const j = r ? await r.json().catch(() => ({})) : {};
    alert('Could not ' + (add ? 'add' : 'dismiss') + ' "' + name + '"' + (j.detail ? ': ' + detailText(j.detail) : r ? '' : ' (server not answering)'));
}
function refreshAll(btn) { startRefresh(null, btn); }
function refreshFeed(name, btn) { startRefresh(name, btn); }

// Refresh UI state, in one place (QA 2026-09-27 found every way the old
// "remember the clicked button" globals went wrong): while a run is going,
// the toolbar button and EVERY row Refresh button are disabled, so nothing
// can start a second run and clobber the first one's saved label; there is
// exactly one status poller; and a page loaded mid-run adopts the run
// (adoptRunningRefresh) instead of offering a Refresh that can only 409.
const FEEDING_HTML = 'Feeding<span class="feeding-dots" aria-hidden="true"><i></i><i></i><i></i></span>';
// runOwned: THIS page asked for the run, so it reloads when the run ends.
// An adopted run (the scheduler's, another tab's) doesn't: openphish alone
// refreshes every 15 min, and reloading on each one jumped every open
// dashboard back to the top with its panels closed (review, 2026-09-28).
let refreshActive = false, pollActive = false, runOwned = false;
let refreshQueue = [];
function showQueued(btn) {
    if (!btn) return;
    if (!btn.dataset.label) btn.dataset.label = btn.dataset.restore || btn.innerHTML;
    delete btn.dataset.restore;
    btn.textContent = 'Queued';
    btn.classList.remove('refreshing');
    btn.classList.add('queued');
    btn.disabled = true;
    btn.title = 'Queued: will refresh when the current run finishes';
}
function unqueueButton(btn) {
    if (!btn) return;
    btn.classList.remove('queued');
    btn.disabled = false;
    btn.title = '';
    if (btn.dataset.label) { btn.innerHTML = btn.dataset.label; delete btn.dataset.label; }
}
function clearQueue() {
    refreshQueue.forEach(q => unqueueButton(q.btn));
    refreshQueue = [];
}
// Start the next queued feed; false when nothing is waiting. Every way a run
// can end goes through here, a refused start included: it used to return
// early and leave the rest of the queue stuck on "Queued".
function runNextQueued() {
    const next = refreshQueue.shift();
    if (!next) return false;
    unqueueButton(next.btn);
    startRefresh(next.name, next.btn, true);
    return true;
}
function rowRefreshButtons() { return document.querySelectorAll('.row-refresh'); }
function setRunningUi(initiator) {
    const globalBtn = document.getElementById('refresh-all-btn');
    refreshActive = true;
    // The toolbar button always shows the run; a row that started it does too.
    [globalBtn, initiator].forEach(b => {
        if (!b) return;
        // A button still showing a flashButton message ("Failed") keeps its
        // real label in dataset.restore: capturing innerHTML here stored
        // "Failed" as the label for good.
        if (!b.dataset.label) b.dataset.label = b.dataset.restore || b.innerHTML;
        delete b.dataset.restore;
        b.innerHTML = FEEDING_HTML;
        b.classList.add('refreshing');
        b.disabled = true;
    });
    if (globalBtn) globalBtn.disabled = true;
    setBrandState('running');
}
function endRefreshUi() {
    refreshActive = false;
    const globalBtn = document.getElementById('refresh-all-btn');
    [globalBtn, ...rowRefreshButtons()].forEach(b => {
        if (!b || b.classList.contains('queued')) return;
        if (b.dataset.label) { b.innerHTML = b.dataset.label; delete b.dataset.label; }
        b.classList.remove('refreshing');
        b.disabled = false;
    });
}
// A row click's only other feedback is the status line at the top of the
// page, often a screen away: say it on the button too, briefly.
function flashButton(btn, text) {
    if (!btn || btn.id === 'refresh-all-btn') return;
    if (!btn.dataset.restore) btn.dataset.restore = btn.innerHTML;   // the real label, not a flash
    const label = btn.dataset.restore;
    btn.textContent = text;
    setTimeout(() => {
        if (btn.classList.contains('refreshing')) return;   // setRunningUi owns it now
        btn.innerHTML = label; delete btn.dataset.restore;
    }, 3000);
}
async function startRefresh(name, initiator, fromQueue) {
    const status = document.getElementById('refresh-status');
    if (refreshActive) {
        if (name && initiator && !refreshQueue.some(q => q.name === name)) {
            showQueued(initiator);
            refreshQueue.push({name, btn: initiator});
            runOwned = true;
            if (status) status.textContent = 'Queued ' + name + ' (' + refreshQueue.length + ' waiting).';
        }
        return;
    }
    setRunningUi(initiator && initiator.id !== 'refresh-all-btn' ? initiator : null);
    runOwned = true;     // the operator asked: show them the result when it lands
    const url = '/api/refresh' + (name ? '?feed=' + encodeURIComponent(name) : '');
    let r = null;
    try { r = await apiFetch(url, {method:'POST'}); } catch (e) { /* unreachable: below */ }
    if (r && r.ok) {
        status.textContent = 'Refreshing' + (name ? ' ' + name : ' all feeds') + '… this can take a minute.';
    } else if (r && r.status === 409 && fromQueue) {
        // The scheduler took the slot between two queued feeds: keep our turn.
        showQueued(initiator);
        refreshQueue.unshift({name, btn: initiator});
        status.textContent = 'Another refresh is running; ' + name + ' goes next.';
    } else if (r && r.status === 409) {
        // Rejected, not queued: another refresh (the scheduler's, another
        // tab's, the startup fetch) holds the lock. One IS running, so keep
        // showing it and reload when it ends; say this click didn't start it.
        status.textContent = 'A refresh was already running (this click did not start another); ' +
                             'this page updates when it finishes.';
    } else if (!r || r.status === 0 || r.status === 502 || r.status === 503 || r.status === 504) {
        // Server (or its proxy) not answering: typically a tab left open across
        // an upgrade. The poller waits for it and reloads once it's back.
        status.textContent = 'The server isn’t answering (restarting or upgrading?); still trying…';
    } else {
        // A real refusal (404: feed removed in another tab; 403; 500): report
        // it and stop. Polling here used to show the PREVIOUS run's result as
        // if it were this one.
        const j = await r.json().catch(() => ({}));
        endRefreshUi();
        setBrandState('error');
        status.textContent = 'Refresh failed: ' + (j.detail || ('HTTP ' + r.status));
        flashButton(initiator, 'Failed');
        runNextQueued();
        return;
    }
    ensurePolling();
}
// Adopt a run this page didn't start (loaded mid-refresh, or the scheduler's).
function adoptRunningRefresh() {
    if (refreshActive) return;
    setRunningUi(null);
    runOwned = false;
    const status = document.getElementById('refresh-status');
    if (status && !status.textContent) status.textContent = 'A refresh is running.';
    ensurePolling();
}
function ensurePolling() {
    if (pollActive) return;
    pollActive = true;
    pollRefresh();
}
// Names of feeds that errored in a refresh result map ({feed: {status,...}}).
// The logo warns while ANY enabled feed's latest fetch failed (server's
// `failing`), not just feeds in the last run: most runs fetch only the feeds
// that are due, so a later run without the broken feed used to clear it. An
// older server without the field falls back to the last run's failures.
function brandFailing(status, lastRunFailed) {
    return Array.isArray(status && status.failing) ? status.failing.length > 0
                                                    : lastRunFailed.length > 0;
}
function failedFeeds(lastResult) {
    return Object.entries(lastResult || {})
        .filter(([, v]) => v && v.status === 'error')
        .map(([name]) => name);
}
// Header mascot state: '' = idle (still), 'running' = feeding, 'error' = attention.
function setBrandState(state) {
    const logo = document.querySelector('.logo-mark');
    if (!logo) return;
    logo.classList.toggle('brand-running', state === 'running');
    logo.classList.toggle('brand-error', state === 'error');
}
// Unsaved typing or an open dialog: a finished refresh must not reload the
// page out from under it (form.reset() in reloadPage wiped half-typed feeds,
// and an open key dialog would lose the secret being typed).
function pageHasUnsavedWork() {
    if (document.querySelector('.modal-overlay.open')) return true;
    // The Schedule rows and the Connect settings are not forms; they carry
    // data-unsaved-scope (dashboard.html) so an edit there counts too.
    return [...document.querySelectorAll('form input, form textarea, form select, ' +
                                         '[data-unsaved-scope] input, [data-unsaved-scope] textarea, [data-unsaved-scope] select')].some(el => {
        // A browser fills these from saved logins on every load (System's
        // sign-in form): that is not typing, and it blocked every auto-reload.
        if (/^(username|current-password)$/.test(el.autocomplete)) return false;
        if (el.type === 'file') return el.files && el.files.length > 0;
        if (el.type === 'checkbox' || el.type === 'radio') return el.checked !== el.defaultChecked;
        if (el.tagName === 'SELECT') {
            // No option marked selected in the HTML means the first is the default.
            const opts = [...el.options];
            const dflt = Math.max(0, opts.findIndex(o => o.defaultSelected));
            return el.multiple ? opts.some(o => o.selected !== o.defaultSelected) : el.selectedIndex !== dflt;
        }
        return el.value !== el.defaultValue;
    });
}
// Make the current values the saved baseline. pageHasUnsavedWork compares
// against the defaults (defaultValue / defaultChecked / defaultSelected), so a
// value the server fills in with .value is not an operator edit: call this
// after loading or saving a settings panel.
function markSaved(root) {
    if (!root) return;
    root.querySelectorAll('input, select, textarea').forEach(el => {
        if (el.type === 'checkbox' || el.type === 'radio') el.defaultChecked = el.checked;
        else if (el.tagName === 'SELECT') [...el.options].forEach(o => { o.defaultSelected = o.selected; });
        else if (el.type !== 'file') el.defaultValue = el.value;
    });
}
function reloadWhenIdle(status, delay) {
    if (!pageHasUnsavedWork()) { setTimeout(() => reloadPage(), delay); return; }
    offerReload(status, ' Reload to see the new numbers when you’re done here. ');
}
function offerReload(status, text) {
    const btn = document.createElement('button');
    btn.className = 'mini-btn'; btn.type = 'button'; btn.textContent = 'Reload';
    btn.onclick = () => reloadPage();
    status.append(text, btn);
}
// One failed poll used to throw out of here and end polling for good: the
// buttons stayed disabled on "Feeding" and the page never reloaded, even
// after the server came back. A poll that fails (connection refused while
// the container restarts, a proxy's HTML error page) retries with backoff.
let pollFailures = 0;
async function pollRefresh() {
    const status = document.getElementById('refresh-status');
    let j;
    try {
        const r = await fetch('/api/refresh/status');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        j = await r.json();
    } catch (e) {
        pollFailures++;
        status.textContent = 'The server isn’t answering (restarting or upgrading?); still trying…';
        setTimeout(pollRefresh, Math.min(2000 * pollFailures, 10000));
        return;
    }
    const reconnected = pollFailures > 0;
    pollFailures = 0;
    if (j.running) {
        if (reconnected) status.textContent = 'The server is back and refreshing feeds; this page updates when it finishes.';
        setBrandState('running'); setTimeout(pollRefresh, 2000); return;
    }
    pollActive = false;
    endRefreshUi();
    // The pulse card's "refreshing now…" is only ever cleared by
    // updateRefreshPulse, which runs every 30 s: an adopted run would show it
    // for up to that long after the run ended. Flip it here, now.
    const idleEl = document.getElementById('pulse-refresh-idle');
    const runEl = document.getElementById('pulse-refresh-run');
    if (idleEl) idleEl.hidden = false;
    if (runEl) runEl.hidden = true;
    if (reconnected && !j.last_finished) {
        // a restarted server has no record of the run it was in
        clearQueue();
        status.textContent = 'The server restarted. Reloading…';
        setBrandState('error');
        reloadWhenIdle(status, 4000);
        return;
    }
    if (runNextQueued()) return;
    if (j.last_error) {
        status.textContent = 'Last refresh error: ' + j.last_error;
        setBrandState('error');
        return;
    }
    // A refresh completes even when individual feeds error (one flaky feed must
    // not fail the whole cycle) — name them instead of a bare "complete".
    const failed = failedFeeds(j.last_result);
    status.textContent = failed.length
        ? ('Refresh complete — ' + failed.length + ' feed' + (failed.length > 1 ? 's' : '') +
           ' errored: ' + failed.join(', ') + '.')
        : 'Refresh complete.';
    setBrandState((j.last_error || brandFailing(j, failed)) ? 'error' : '');
    // Reload so the table (health badges, "needs attention" flags) reflects
    // the run; linger longer when there's an error to read. A run this page
    // only watched leaves the page where the operator is and offers it.
    if (runOwned) reloadWhenIdle(status, failed.length ? 4000 : 800);
    else offerReload(status, ' ');
}
async function restoreDefaults() {
    if (!confirm('Re-add the curated default feeds that are currently missing?')) return;
    const r = await apiFetch('/api/feeds/restore-defaults', {method:'POST'});
    const j = await r.json().catch(() => ({}));
    if (r.ok) { alert(j.count ? ('Added: ' + j.added.join(', ')) : 'All default feeds already present'); reloadPage(); }
    else { alert('Could not restore defaults: ' + (detailText(j.detail) || r.status)); }
}

// ---- Merged indicators ----
let indOffset = 0, indTotal = 0;
const IND_LIMIT = 50;
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
let indAbort = null;
async function loadIndicators() {
    // Abort the in-flight request when a newer one starts: at large corpus
    // sizes each query is real server work, and a fast typer otherwise
    // stacks them up server-side while the UI shows stale results.
    if (indAbort) indAbort.abort();
    indAbort = new AbortController();
    const q = document.getElementById('ind-q').value.trim();
    let r;
    try {
        r = await fetch('/api/indicators?limit=' + IND_LIMIT + '&offset=' + indOffset + (q ? '&q=' + encodeURIComponent(q) : ''),
                        {signal: indAbort.signal});
    } catch (e) {
        if (e.name === 'AbortError') return;  // superseded by a newer search
        r = null;
    }
    const body = document.getElementById('ind-body');
    const qbNote = document.getElementById('ind-qb');
    qbNote.hidden = true;
    // A failed search used to leave the previous results under the new query.
    const j = r && r.ok ? await r.json().catch(() => null) : null;
    if (!j || !Array.isArray(j.indicators)) {
        body.innerHTML = '<tr><td colspan="7" class="muted">Search failed' +
            (r ? ' (HTTP ' + esc(r.status) + ')' : ' (server not answering)') + '. Try again.</td></tr>';
        document.getElementById('ind-pageinfo').textContent = '';
        return;
    }
    indTotal = j.total;
    if (j.quick_block.length) {
        const on = j.quick_block.filter(e => !e.held).map(e => e.value);
        const held = j.quick_block.filter(e => e.held).map(e => e.value);
        qbNote.textContent = [on.length && 'Blocked by Quick Block: ' + on.join(', '),
            held.length && 'In Quick Block but held back: ' + held.join(', ')].filter(Boolean).join('. ');
        qbNote.hidden = false;
    }
    if (!j.indicators.length) {
        body.innerHTML = '<tr><td colspan="7" class="muted">' +
            (j.quick_block.length ? 'No feed lists it.' : 'No matching indicators.') + '</td></tr>';
    } else {
        // Most pages have no submitted URL at all; the empty column squeezed Sources.
        body.closest('table').classList.toggle('no-sub', !j.indicators.some(i => i.submitted_url));
        body.innerHTML = j.indicators.map(i => {
            const badge = 'tier-' + i.tier;
            // Effective votes can exceed the source count (netblock votes are
            // counted but not listed); flag that with a + so it reads as
            // "more evidence than the sources shown".
            const votes = i.effective_votes == null ? '—'
                : i.effective_votes.toFixed(1) + (i.effective_votes > i.sources.length ? '+' : '');
            // The URL a URL-shaped feed submitted (issue #17): what separates a
            // payload parked on a shared platform from malware on a domain the
            // attacker owns. Ellipsised from the LEFT (CSS) so the asset path —
            // the part that actually distinguishes them — stays readable.
            const sub = i.submitted_url
                ? '<code class="ind-url" title="' + esc(i.submitted_url) + '">' +
                  esc(i.submitted_url) + '</code>'
                : '<span class="muted">—</span>';
            return '<tr><td><button type="button" class="ind-open" title="Why it is listed" data-ip="' + esc(i.ip) +
                '" onclick="openWhitelistModal(this.dataset.ip)"><code>' + esc(i.value) + '</code></button></td>' +
                '<td><span class="badge ' + badge + '">' + esc(i.tier) + '</span></td>' +
                '<td>' + esc(i.confidence_score) + '</td>' +
                '<td title="independent witnesses (overlap-discounted)">' + esc(votes) + '</td>' +
                '<td class="muted" style="font-size:.82em">' + esc(i.sources.join(', ')) + '</td>' +
                '<td class="ind-sub">' + sub + '</td>' +
                '<td><button class="mini-btn" data-ip="' + esc(i.ip) + '" onclick="openWhitelistModal(this.dataset.ip)">Whitelist…</button> <a class="vt-btn" href="https://www.virustotal.com/gui/search/' + encodeURIComponent(i.value) + '" target="_blank" rel="noopener noreferrer" title="Look up on VirusTotal">VT</a></td></tr>';
        }).join('');
    }
    const start = indTotal ? indOffset + 1 : 0;
    const end = Math.min(indOffset + IND_LIMIT, indTotal);
    document.getElementById('ind-pageinfo').textContent = start + '–' + end + ' of ' + indTotal.toLocaleString();
    document.getElementById('ind-prev').disabled = indOffset <= 0;
    document.getElementById('ind-next').disabled = end >= indTotal;
}
function indPage(dir) {
    indOffset = Math.max(0, indOffset + dir * IND_LIMIT);
    loadIndicators();
}
let indDebounce;
// The indicators table lives on /indicators only, so this bootstrap must be
// a no-op on the dashboard (app.js is shared by both pages).
document.addEventListener('DOMContentLoaded', () => {
    const q = document.getElementById('ind-q');
    if (!q) return;
    q.addEventListener('input', () => {
        clearTimeout(indDebounce);
        indDebounce = setTimeout(() => { indOffset = 0; loadIndicators(); }, 300);
    });
    loadIndicators();  // honors any ?q= the dashboard lookup box deep-linked with
});

// Dashboard lookup box: jump to the indicators page filtered to one address,
// so the common "is this IP in my feeds?" question never needs the full list.
function lookupIndicator(e) {
    e.preventDefault();
    const ip = document.getElementById('lookup-ip').value.trim();
    location.href = '/indicators' + (ip ? '?q=' + encodeURIComponent(ip) : '');
    return false;
}
async function addIndicator(e) {
    e.preventDefault();
    const ip = document.getElementById('ind-add').value.trim();
    if (!ip) return false;
    const r = await apiFetch('/api/indicators', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip})});
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.success !== false) { document.getElementById('ind-add').value=''; indOffset=0; loadIndicators(); }
    else { alert('Could not add: ' + (j.message || detailText(j.detail) || r.status)); }
    return false;
}

// ---- False-positive modal (opened from a feed row's "N FP" badge) ----
// Lets an operator review what a feed was penalized for and forgive it,
// without touching the whitelist entries themselves.
let fpModalFeed = null;
async function openFpModal(feed) {
    fpModalFeed = feed;
    document.getElementById('fp-modal-feed').textContent = feed;
    document.getElementById('fp-modal-summary').textContent = '';
    const list = document.getElementById('fp-modal-list');
    list.textContent = 'Loading…';
    openModal('fp-modal');
    try {
        const r = await fetch('/api/feeds/' + encodeURIComponent(feed) + '/false-positives');
        if (!r.ok) throw new Error(r.status);
        const j = await r.json();
        document.getElementById('fp-modal-summary').textContent =
            j.count + ' flagged of ' + j.reported.toLocaleString() + ' reported — reputation reduced ~' + j.penalty_pct + '%';
        list.innerHTML = j.entries.length ? j.entries.map(e =>
            '<div class="fp-row"><code>' + esc(e.ip) + '</code>' +
            (e.whitelisted ? '' : ' <span class="badge badge-warn" title="No whitelist entry remains for this IP">orphaned</span>') +
            ' <button class="rm-btn" data-ip="' + esc(e.ip) + '" onclick="clearOneFp(this.dataset.ip)">Clear</button></div>'
        ).join('') : '<span class="muted">none</span>';
    } catch (e) { list.textContent = 'Could not load false positives'; }
}
function closeFpModal() { closeModal('fp-modal'); fpModalFeed = null; }   // closeModal returns focus
function openFeedInfo(name) {
    const raw = document.getElementById('feed-meta-json');
    let map = {};
    try { map = raw ? JSON.parse(raw.textContent || '{}') : {}; } catch (e) { map = {}; }
    const m = map[name] || {};
    document.getElementById('feed-info-name').textContent = name;
    document.getElementById('feed-info-summary').textContent = m.summary || 'No description available.';
    const dl = document.getElementById('feed-info-details');
    dl.textContent = '';
    const comm = m.commercial_ok === true ? 'Allowed'
        : m.commercial_ok === false ? 'Non-commercial / no redistribution'
        : 'Check publisher terms';
    const rows = [
        ['Publisher', m.publisher || 'Unknown', m.homepage || ''],
        ['Source type', m.source_type_label || m.source_type || 'Unknown', ''],
        ['License', m.license || 'Unknown', ''],
        ['Commercial use', comm, ''],
    ];
    if (m.attribution) rows.push(['Attribution', m.attribution, '']);
    if ((m.overlaps || []).length) rows.push(['Overlap', m.overlaps.join('; '), '']);
    // Declared lineage: why two of these on one entry count as one vote.
    const one = ' (each pair counts as one vote)';
    if ((m.republishes || []).length) rows.push(['Republishes', m.republishes.join(', ') + one, '']);
    if ((m.republished_by || []).length) rows.push(['Republished by', m.republished_by.join(', ') + one, '']);
    rows.forEach(([label, val, href]) => {
        const dt = document.createElement('dt');
        dt.textContent = label;
        const dd = document.createElement('dd');
        if (href) {
            const a = document.createElement('a');
            a.href = href;
            a.target = '_blank';
            a.rel = 'noopener';
            a.textContent = val;
            dd.appendChild(a);
        } else {
            dd.textContent = val;
        }
        dl.appendChild(dt);
        dl.appendChild(dd);
    });
    openModal('feed-info-modal');
}
function closeFeedInfoModal() { closeModal('feed-info-modal'); }
async function previewFeedImpact(name, btn) {
    document.getElementById('feed-preview-name').textContent = name;
    const statusEl = document.getElementById('feed-preview-status');
    const warnEl = document.getElementById('feed-preview-warnings');
    const dl = document.getElementById('feed-preview-details');
    statusEl.textContent = 'Fetching feed in memory and simulating scoring...';
    warnEl.textContent = '';
    dl.textContent = '';
    const origText = btn ? btn.textContent : 'Preview';
    if (btn) { btn.disabled = true; btn.textContent = 'Previewing...'; }
    openModal('feed-preview-modal');
    try {
        const r = await apiFetch('/api/feeds/' + encodeURIComponent(name) + '/preview', {method: 'POST'});
        const j = r ? await r.json().catch(() => ({})) : {};
        if (!r || !r.ok) {
            statusEl.textContent = 'Preview failed: ' + (detailText(j.detail) || (r ? r.status : 'server not answering'));
            return;
        }
        statusEl.textContent = 'Read-only simulation complete (no database changes made).';
        (j.warnings || []).forEach(w => {
            const p = document.createElement('p');
            p.className = 'hint warn-text';
            p.textContent = w;
            warnEl.appendChild(p);
        });
        const fmtDelta = d => (d > 0 ? '+' + Number(d).toLocaleString() : String(d));
        const t = j.tiers || {};
        const cur = t.current || {};
        const del = t.delta || {};
        const proj = t.projected || {};
        const ov = (j.top_overlaps || []).map(o => o.pct + '% in ' + o.feed).join(', ') || 'none';
        const rows = [
            ['Parsed / Eligible', Number(j.parsed_count).toLocaleString() + ' / ' + Number(j.eligible_count).toLocaleString()],
            ['Net-new ' + (j.kind === 'domain' ? 'domains' : 'IPs'), '+' + Number(j.net_new).toLocaleString() + ' (' + Number(j.already_present).toLocaleString() + ' already in corpus)'],
            ['High tier', Number(proj.high).toLocaleString() + ' (' + fmtDelta(del.high) + ' from ' + Number(cur.high).toLocaleString() + ')'],
            ['Medium tier', Number(proj.medium).toLocaleString() + ' (' + fmtDelta(del.medium) + ' from ' + Number(cur.medium).toLocaleString() + ')'],
            ['Everything tier', Number(proj.everything).toLocaleString() + ' (' + fmtDelta(del.everything) + ' from ' + Number(cur.everything).toLocaleString() + ')'],
            ['Top overlaps', ov],
            ['Suppressed', Number(j.ownership_guard_hits).toLocaleString() + ' Ownership Guard, ' + Number(j.never_block_hits).toLocaleString() + ' Never-Block, ' + Number(j.safety_excluded).toLocaleString() + ' Safety'],
        ];
        if (j.authoritative) {
            rows.push(['Shared-platform guard', Number(j.shared_platform_guarded).toLocaleString() + ' held from force-High']);
        }
        rows.forEach(([label, val]) => {
            const dt = document.createElement('dt');
            dt.textContent = label;
            const dd = document.createElement('dd');
            dd.textContent = val;
            dl.appendChild(dt);
            dl.appendChild(dd);
        });
    } catch (e) {
        statusEl.textContent = 'Preview failed: server not answering';
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = origText; }
    }
}
function closeFeedPreviewModal() { closeModal('feed-preview-modal'); }
async function clearOneFp(ip) {
    if (!fpModalFeed) return;
    const r = await apiFetch('/api/feeds/' + encodeURIComponent(fpModalFeed) +
        '/false-positives?ip=' + encodeURIComponent(ip), {method: 'DELETE'});
    if (r.ok) { reloadPage(); } else { const j = await r.json().catch(() => ({})); alert('Could not clear: ' + (detailText(j.detail) || r.status)); }
}
async function clearAllFp() {
    if (!fpModalFeed) return;
    if (!confirm('Clear all false-positive flags against "' + fpModalFeed + '"?\n\nThe feed\'s reputation penalty is removed. Whitelisted IPs stay whitelisted.')) return;
    const r = await apiFetch('/api/feeds/' + encodeURIComponent(fpModalFeed) + '/false-positives', {method: 'DELETE'});
    if (r.ok) { reloadPage(); } else { const j = await r.json().catch(() => ({})); alert('Could not clear: ' + (detailText(j.detail) || r.status)); }
}

// ---- Whitelist modal (shows which feed reported the IP) ----
let wlModalIp = null;
// Fills in after the dialog opens: the first one after a rescore reads every
// listing, later ones answer at once.
async function loadVotes(ip) {
    const box = document.getElementById('wl-modal-votes');
    if (!box) return;
    box.hidden = false;
    box.textContent = 'Adding up the votes…';
    let j = null;
    try {
        const r = await fetch('/api/indicators/' + encodeURIComponent(ip) + '/votes');
        if (r.ok) j = await r.json();
    } catch (e) { /* shown below */ }
    if (wlModalIp !== ip) return;      // another entry was opened meanwhile
    if (!j) { box.textContent = 'Could not load the vote breakdown'; return; }
    if (!j.available) { box.hidden = true; return; }
    document.getElementById('wl-modal-sources').hidden = true;   // the table names them all
    const tier = t => t.charAt(0).toUpperCase() + t.slice(1);
    box.innerHTML = '<table>' + j.sources.map(s =>
        '<tr' + (s.votes ? '' : ' class="zero"') + '><td><code>' + esc(s.source) + '</code>' +
        '<div class="muted">' + (s.network ? 'lists ' + esc(s.network) + ', ' : '') + esc(s.why) + '</div></td>' +
        '<td>' + esc(s.votes.toFixed(2)) + '</td></tr>').join('') +
        '<tr class="total"><td>' + esc(tier(j.tier)) + ': ' + esc(j.reason) + '</td><td>' +
        esc(j.votes.toFixed(2)) + '</td></tr></table>' +
        (j.stale ? '<div class="muted">Listings changed since the last scoring. It is on ' +
            esc(tier(j.stored_tier)) + ' until the next refresh.</div>' : '');
}
async function openWhitelistModal(ip) {
    wlModalIp = ip;
    document.getElementById('wl-modal-ip').textContent = ip;
    document.getElementById('wl-modal-note').value = '';
    document.getElementById('wl-modal-reason').value = '';   // never carry a reason over
    const scope = document.getElementById('wl-modal-scope');
    const srcBox = document.getElementById('wl-modal-sources');
    scope.innerHTML = '<option value="*">All tiers</option>' +
        '<option value="tier:high">High only</option>' +
        '<option value="tier:medium">Medium only</option>' +
        '<option value="tier:low">Everything only</option>';
    srcBox.textContent = 'Loading…';
    srcBox.hidden = false;
    const votesBox = document.getElementById('wl-modal-votes');
    if (votesBox) { votesBox.textContent = ''; votesBox.hidden = true; }
    const urlField = document.getElementById('wl-modal-url-field');
    const urlCode = document.getElementById('wl-modal-url');
    if (urlCode) { urlCode.textContent = ''; urlCode.title = ''; }   // never carry over
    if (urlField) urlField.hidden = true;
    try {
        const r = await fetch('/api/indicators/' + encodeURIComponent(ip));
        if (!r.ok) throw new Error(r.status);
        const j = await r.json();
        const sources = j.sources || [];
        srcBox.innerHTML = sources.length
            ? sources.map(s => '<code>' + esc(s) + '</code>').join(' ')
            : '<span class="muted">no feed sources on record</span>';
        loadVotes(ip);
        // The submitted URL of a URL-shaped feed line (issue #17), in the
        // dialog where the block/allow call is actually made. textContent, not
        // innerHTML: this string came from a feed.
        if (urlCode) {
            urlCode.textContent = j.submitted_url || '';
            urlCode.title = j.submitted_url || '';
        }
        if (urlField) urlField.hidden = !j.submitted_url;
    } catch (e) { srcBox.textContent = 'Could not load sources'; }
    openModal('wl-modal');
}
function closeWlModal() { closeModal('wl-modal'); wlModalIp = null; }
async function confirmWlModal() {
    if (!wlModalIp) return;
    const reasonSel = document.getElementById('wl-modal-reason');
    if (!reasonSel.value) {
        alert('Choose a reason. Only "False positive" lowers the reporting feeds\' reputation.');
        reasonSel.focus();
        return;
    }
    const body = {
        ip: wlModalIp,
        feed_name: document.getElementById('wl-modal-scope').value,
        reason_code: document.getElementById('wl-modal-reason').value,
        reason: document.getElementById('wl-modal-note').value.trim(),
        added_by: 'dashboard',
    };
    const r = await apiFetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.success !== false) { closeWlModal(); reloadPage(); }
    else { alert('Could not whitelist: ' + (j.message || detailText(j.detail) || r.status)); }
}

// The pulse row is server-rendered, but SOC dashboards sit open for days —
// a "Last refresh" card frozen at page-load time reads as broken (and once
// showed "first fetch pending" for a full day on a tab opened during
// container startup). Poll the cheap status endpoint and rewrite just this
// card; the heavier cards refresh on natural page loads.
let initialLastFinished = null;
function updateHeaderHealthPill(h) {
    const pill = document.getElementById('header-health-pill');
    if (!pill || !h) return;
    const failing = Array.isArray(h.failing) ? h.failing : [];
    const pending = Array.isArray(h.pending) ? h.pending : [];
    pill.classList.toggle('warn', failing.length > 0);
    pill.classList.toggle('pending', failing.length === 0 && pending.length > 0);
    if (failing.length > 0) {
        pill.title = 'problem: ' + failing[0] + (failing.length > 1 ? ' +' + (failing.length - 1) + ' more' : '');
    } else if (pending.length > 0) {
        pill.title = pending.length + ' awaiting first fetch';
    } else {
        pill.title = 'all feeds reporting';
    }
    pill.textContent = '';
    const dot = document.createElement('i');
    dot.setAttribute('aria-hidden', 'true');
    pill.appendChild(dot);
    pill.appendChild(document.createTextNode(h.healthy + ' of ' + h.total + ' enabled feeds healthy'));
    if (failing.length > 0) {
        const span = document.createElement('span');
        span.className = 'health-name';
        span.textContent = ': ' + failing[0] + (failing.length > 1 ? ' +' + (failing.length - 1) : '');
        pill.appendChild(span);
    }
}
function updateRefreshPulse(fromVisibility) {
    const card = document.getElementById('pulse-refresh');
    if (!card) return;
    fetch('/api/refresh/status').then(r => r.json()).then(j => {
        if (j.health) updateHeaderHealthPill(j.health);
        const n = document.getElementById('pulse-refresh-n');
        const sub = document.getElementById('pulse-refresh-sub');
        // Plain words while a run is going: this is one line of inline text,
        // and the old chomper + "nom nom nom" collided with it. The rail's
        // logo chomps meanwhile (setBrandState), so the motion isn't lost.
        document.getElementById('pulse-refresh-idle').hidden = !!j.running;
        document.getElementById('pulse-refresh-run').hidden = !j.running;
        if (j.running) {
            card.classList.remove('warn');
            adoptRunningRefresh();   // loaded mid-run, or the scheduler's run
            return;
        }
        if (refreshActive) return;   // our poller is finishing it off
        // Idle: mascot reflects whether any enabled feed is failing right now.
        setBrandState((j.last_error || brandFailing(j, failedFeeds(j.last_result))) ? 'error' : '');
        if (!j.last_finished) return;  // still pre-first-fetch: leave as rendered
        if (initialLastFinished === null) {
            initialLastFinished = j.last_finished;
        } else if (fromVisibility && j.last_finished !== initialLastFinished && !pageHasUnsavedWork()) {
            reloadPage();
            return;
        }
        const ageMin = Math.max(0, Math.floor((Date.now() - Date.parse(j.last_finished)) / 60000));
        n.innerHTML = ageMin + 'm<small> ago</small>';
        // "next" is the soonest feed due (each runs on its own clock).
        const next = j.next;
        const overdue = !!(next && next.late);
        card.classList.toggle('warn', overdue);
        if (next) {
            sub.textContent = overdue ? 'overdue' : 'next in ~' + Math.ceil(next.in_s / 60) + 'm';
            sub.title = 'next: ' + next.feed;
        }
    }).catch(() => {});  // transient failure: keep last shown values
}
document.addEventListener('DOMContentLoaded', () => {
    if (!document.getElementById('pulse-refresh')) {
        // Views without the pulse card still show the run and its buttons.
        if (document.getElementById('refresh-all-btn')) {
            fetch('/api/refresh/status').then(r => r.json())
                .then(j => { if (j.running) adoptRunningRefresh(); }).catch(() => {});
        }
        return;
    }
    updateRefreshPulse();
    setInterval(updateRefreshPulse, 30000);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) updateRefreshPulse(true);
    });
});

// Blocked-IP country heatmap: lazy, on-demand. The dashboard route never
// computes geo data — this fetches /api/geo/countries only the first time
// the user expands the collapsed <details id=geo-heatmap>, then caches.
let geoLoaded = false;

// Counts are extremely skewed — the top country is routinely 25%+ of all
// indicators while the tail is fractions of a percent. Linear hides the tail
// entirely; log flattens so hard that a 1,000-IP country looks as hot as a
// 20,000-IP one. Square root of the share keeps the leader clearly dominant
// while the middle of the pack stays distinguishable.
function geoShade(n, max) {
    if (!n) return null;
    const t = Math.sqrt(n / max);
    const hue = 45 - 40 * t;            // amber -> red, matching the overlap map
    return 'hsl(' + hue.toFixed(0) + ' 88% 55% / ' + (0.14 + 0.82 * t).toFixed(2) + ')';
}

function renderGeo(data, world) {
    const wrap = document.querySelector('#geo-heatmap .geo-wrap');
    if (!wrap) return;
    const rows = data.data || [];
    if (!rows.length) {
        wrap.innerHTML = '<p class="muted">Geo data not built yet. Run the generator with a DB-IP country CSV to populate the offline table.</p>';
        return;
    }
    const total = data.total || 0;
    const byIso = {};
    let max = 0;
    for (const [iso, , n] of rows) { byIso[iso] = n; if (n > max) max = n; }

    let svg = '';
    if (world && world.paths) {
        const names = world.names || {};
        const shapes = [];
        for (const iso in world.paths) {
            const n = byIso[iso] || 0;
            const fill = geoShade(n, max) || 'rgba(255,255,255,.05)';
            const name = names[iso] || iso;
            const label = n
                ? name + ' — ' + n.toLocaleString() +
                  (total ? ' (' + (100 * n / total).toFixed(1) + '%)' : '')
                : name + ' — none';
            shapes.push('<path d="' + world.paths[iso] + '" fill="' + fill +
                '" fill-rule="evenodd" stroke="rgba(255,255,255,.10)" stroke-width="0.4"><title>' +
                esc(label) + '</title></path>');
        }
        svg = '<svg class="geo-map" viewBox="0 0 1000 500" width="100%" height="100%" preserveAspectRatio="xMidYMid meet" role="img" ' +
              'aria-label="Blocked indicators by country">' + shapes.join('') + '</svg>';
    }

    // Ranked list stays: the map shows spread, the list gives exact numbers
    // (and covers countries too small to see, like Singapore or Hong Kong).
    let bars = '<div class="geo-bars">';
    for (const [, name, n] of rows.slice(0, 10)) {
        const pct = total ? (100 * n / total).toFixed(1) : '0.0';
        bars += '<div class="geo-bar-row"><span class="geo-bar-name">' + esc(name) +
                '</span><span class="geo-bar-track"><i style="width:' +
                (max ? (100 * n / max).toFixed(1) : 0) + '%"></i></span>' +
                '<span class="geo-bar-val">' + n.toLocaleString() + ' (' + pct + '%)</span></div>';
    }
    bars += '</div>';
    wrap.innerHTML = svg + bars;
}

function loadGeoOnce() {
    if (geoLoaded) return;
    geoLoaded = true;
    const wrap = document.querySelector('#geo-heatmap .geo-wrap');
    if (wrap) wrap.innerHTML = '<p class="muted">Loading geo data…</p>';
    // Country shapes are a static 64 KB file fetched only on first expand, so
    // a dashboard load that never opens this panel pays nothing for the map.
    // A failed map fetch still renders the ranked list.
    // apiFetch resolves (not rejects) on a network failure, so a read that
    // needs data must check ok itself or it would render the error body.
    const okJson = r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); };
    Promise.all([
        apiFetch('/api/geo/countries').then(okJson),
        fetch('/static/world-paths.json').then(r => r.json()).catch(() => null),
    ]).then(([data, world]) => renderGeo(data, world))
        .catch(() => {
            // Allow a retry on the next expand rather than stranding the
            // panel on a permanent error.
            geoLoaded = false;
            const w = document.querySelector('#geo-heatmap .geo-wrap');
            if (w) w.innerHTML = '<p class="muted">Geo data unavailable — reopen to retry.</p>';
        });
}
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('geo-heatmap');
    if (!box) return;
    box.addEventListener('toggle', () => { if (box.open) loadGeoOnce(); });
});

// ---- Problematic TLDs (lazy, on-demand — same pattern as the geo panel) ----
// Ranked horizontal bars: TLD abuse is heavily skewed and a pie fails on the
// long tail, so the top ~15 get bars and the rest collapse into one honest
// "other" row instead of vanishing.
let tldLoaded = false;
const TLD_TOP = 15;

function renderTlds(data) {
    const wrap = document.querySelector('#tld-panel .tld-wrap');
    if (!wrap) return;
    const rows = data.data || [];
    const total = data.total || 0;
    if (!rows.length) {
        wrap.innerHTML = '<p class="muted">No domain indicators yet — enable a domain feed and refresh.</p>';
        return;
    }
    const top = rows.slice(0, TLD_TOP);
    const rest = rows.slice(TLD_TOP);
    const otherN = rest.reduce((s, r) => s + r[1], 0);
    const max = top[0][1];
    let bars = '<div class="tld-bars">';
    for (const [tld, n] of top) {
        const pct = total ? (100 * n / total).toFixed(1) : '0.0';
        bars += '<div class="geo-bar-row"><span class="geo-bar-name"><code>.' + esc(tld) +
                '</code></span><span class="geo-bar-track"><i style="width:' +
                (max ? (100 * n / max).toFixed(1) : 0) + '%"></i></span>' +
                '<span class="geo-bar-val">' + n.toLocaleString() + ' (' + pct + '%)</span></div>';
    }
    if (otherN) {
        const pct = total ? (100 * otherN / total).toFixed(1) : '0.0';
        bars += '<div class="geo-bar-row tld-other"><span class="geo-bar-name muted">other (' +
                rest.length + ' TLDs)</span><span class="geo-bar-track"><i style="width:' +
                (max ? Math.min(100, 100 * otherN / max).toFixed(1) : 0) + '%"></i></span>' +
                '<span class="geo-bar-val">' + otherN.toLocaleString() + ' (' + pct + '%)</span></div>';
    }
    bars += '</div>';
    wrap.innerHTML = '<p class="hint" style="margin-top:8px">Blocked domains by top-level domain — ' +
        'a TLD carrying a big share of the corpus is one to watch (or block wholesale at the DNS filter).</p>' + bars;
}

function loadTldsOnce() {
    if (tldLoaded) return;
    tldLoaded = true;
    const wrap = document.querySelector('#tld-panel .tld-wrap');
    if (wrap) wrap.innerHTML = '<p class="muted">Loading TLD data…</p>';
    apiFetch('/api/domains/tlds').then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(renderTlds)
        .catch(() => {
            tldLoaded = false;  // allow a retry on the next expand
            const w = document.querySelector('#tld-panel .tld-wrap');
            if (w) w.innerHTML = '<p class="muted">TLD data unavailable — reopen to retry.</p>';
        });
}
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('tld-panel');
    if (!box) return;
    box.addEventListener('toggle', () => { if (box.open) loadTldsOnce(); });
});

// ---- UniFi push integration panel ----
// Settings load lazily on first expand; credentials go through a dedicated
// modal (password-type input, write-only POST — never echoed back).
let unifiLoaded = false;

function unifiCapNote(sum) {
    // The tier overflowed the gateway group cap: say how much was withheld and
    // the weakest score still enforced, so a "green" push that is not full
    // coverage reads honestly instead of looking complete (issue #20).
    if (!sum || !sum.withheld) return '';
    let s = ' · ' + sum.withheld.toLocaleString() + ' withheld at cap';
    if (sum.kept_score_floor != null) s += ' (kept \u2265 ' + sum.kept_score_floor.toFixed(2) + ')';
    return s;
}

function refusedNote(sum) {
    // What a push left out on purpose, so a shorter list is never read as a
    // complete one: the operator's never-block entries, and addresses inside
    // a vendor's shared front ends (named by vendor). Shared by the UniFi and
    // CrowdSec status lines, which are written with textContent: vendor names
    // come from a fetched bundle and from config.
    if (!sum) return '';
    let s = '';
    if (sum.never_block_refused) s += ' · ' + sum.never_block_refused.toLocaleString() +
        ' left out by your never-block list';
    if (sum.ownership_refused) {
        const by = sum.ownership_refused_by_vendor || {};
        const names = Object.keys(by).sort().map(k => k + ' ' + by[k].toLocaleString());
        s += ' · ' + sum.ownership_refused.toLocaleString() +
            ' left out as shared vendor addresses' + (names.length ? ' (' + names.join(', ') + ')' : '');
    }
    return s;
}

function guardNote(g) {
    // Which ranges the shared-address guard is working from. Only DNS
    // resolvers and Cloudflare are built in; the other vendors arrive in a
    // bundle fetched once a day, so say when that has not happened.
    if (!g) return '';
    if (!g.enabled) return 'Shared-address guard off';
    if (g.bundle_loaded) return 'Shared-address guard: ' + g.vendors.length + ' vendor range sets';
    if (!g.remote_enabled) return 'Shared-address guard: built-in ranges only';
    return 'Shared-address guard: built-in ranges only (vendor ranges ' +
        (g.fetch_failed ? 'could not be fetched' : 'not fetched yet') + ')';
}

function unifiRenderStatus(s) {
    const el = document.getElementById('unifi-status');
    if (!el) return;
    let parts = [];
    parts.push(s.credentials_configured ? 'Credentials ✓' : 'Credentials not set');
    const btn = document.getElementById('unifi-creds-btn');
    if (btn) btn.textContent = s.credentials_configured ? 'Credentials ✓' : 'Set credentials';
    if (s.last_push) {
        const at = s.last_push.at ? new Date(s.last_push.at).toLocaleString() : '?';
        if (s.last_push.error) parts.push('Last push FAILED ' + at + ': ' + s.last_push.error);
        else if (s.last_push.summary) {
            const sum = s.last_push.summary;
            let msg = 'Last push ' + at + ': ' + sum.entries.toLocaleString() +
                ' IPs in ' + sum.groups + ' group(s)' + unifiCapNote(sum) + refusedNote(sum);
            // The domain push is retired: a push only clears what it left on
            // the gateway. Say so once it has, and say if it could not.
            if (sum.domains_withdrawn) msg += ' · domain push retired: replaced ' +
                sum.domains_withdrawn + ' domain list(s) on the gateway with a placeholder that blocks nothing';
            if (sum.domain_error) msg += ' · ' + sum.domain_error;
            parts.push(msg);
        }
    } else {
        parts.push('No push yet');
    }
    const guard = guardNote(s.ownership_guard);
    if (guard) parts.push(guard);
    el.textContent = parts.join(' · ');
}

async function loadUnifiOnce() {
    if (unifiLoaded) return;
    unifiLoaded = true;
    try {
        const r = await apiFetch('/api/integrations/unifi');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const s = await r.json();
        document.getElementById('unifi-enabled').checked = !!s.enabled;
        document.getElementById('unifi-host').value = s.host || '';
        document.getElementById('unifi-tier').value = s.tier || 'high';
        unifiListCounts = s.list_counts || {};
        unifiPerList = s.max_per_group || 5000;
        unifiShowListCount();
        unifiListNote();
        // Only an install that had the retired domain push switched on is
        // told what happened to its list.
        const retired = document.getElementById('unifi-domain-retired');
        if (retired) retired.style.display = s.domain_tier_was ? '' : 'none';
        markSaved(document.getElementById('unifi-panel'));
        unifiRenderStatus(s);
    } catch (e) {
        unifiLoaded = false;
        const el = document.getElementById('unifi-status');
        if (el) el.textContent = 'Could not load settings — reopen to retry.';
    }
}
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('unifi-panel');
    if (!box) return;
    box.addEventListener('toggle', () => { if (box.open) loadUnifiOnce(); });
    document.getElementById('unifi-tier').addEventListener('change', () => {
        unifiShowListCount();
        unifiListNote();
    });
    document.getElementById('unifi-lists').addEventListener('input', unifiListNote);
});

// Lists per tier, as saved ({high: 1, ...}); the Lists field shows the
// selected tier's.
let unifiListCounts = {}, unifiPerList = 5000;
function unifiShowListCount() {
    document.getElementById('unifi-lists').value =
        unifiListCounts[document.getElementById('unifi-tier').value] || 1;
}
// A UniFi policy references exactly ONE list (every firmware), so a list
// without its own policy blocks nothing: say so before Save, not after.
function unifiListNote() {
    const el = document.getElementById('unifi-tier-warning');
    const n = Number(document.getElementById('unifi-lists').value);
    const show = Number.isInteger(n) && n > 1;
    el.textContent = show ? '\u26a0 ' + n + ' lists hold up to ' + (n * unifiPerList).toLocaleString() +
        ' addresses. Each list needs its own policy per direction in UniFi, and blocks nothing until it has one.' : '';
    el.style.display = show ? '' : 'none';
}

async function unifiDismissDomainNotice() {
    // Clears what the retired domain push had saved; the notice is shown
    // only while that is still there.
    const r = await apiFetch('/api/integrations/unifi', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({dismiss_domain_notice: true})});
    if (r.ok) document.getElementById('unifi-domain-retired').style.display = 'none';
    else alert('Could not save: the server isn\'t answering. Try again.');
}

async function unifiSave(quiet) {
    const body = {
        enabled: document.getElementById('unifi-enabled').checked,
        host: document.getElementById('unifi-host').value.trim(),
        tier: document.getElementById('unifi-tier').value,
        list_count: Number(document.getElementById('unifi-lists').value),
    };
    if (!document.getElementById('unifi-lists').checkValidity() || !body.list_count) {
        alert('Lists must be a whole number from 1 to 10.');
        return false;
    }
    const r = await apiFetch('/api/integrations/unifi', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({}));
    if (r.ok) {
        unifiListCounts = j.list_counts || unifiListCounts;
        markSaved(document.getElementById('unifi-panel'));   // saved: what is shown is the baseline now
        unifiRenderStatus(j);
        // A new gateway host clears the saved login server-side (it was bound
        // to the old gateway) — say so, even on a quiet save, or the next
        // Test/push just fails with "credentials not set".
        if (j.credentials_cleared) {
            alert('Gateway host changed, so the saved UniFi login was cleared. '
                + 'Re-enter it with "Set credentials" for the new gateway.');
        } else if (!quiet) {
            alert('UniFi settings saved');
        }
        return true;
    }
    alert('Could not save: ' + (detailText(j.detail) || r.status));
    return false;
}

function openUnifiCredsModal() {
    document.getElementById('unifi-cred-user').value = '';
    document.getElementById('unifi-cred-pass').value = '';
    openModal('unifi-creds-modal');
}
function closeUnifiCredsModal() {
    // Clear the fields on close so the password never lingers in the DOM.
    document.getElementById('unifi-cred-user').value = '';
    document.getElementById('unifi-cred-pass').value = '';
    closeModal('unifi-creds-modal');   // returns focus to the opener, like the others
}
async function saveUnifiCreds() {
    const body = {
        username: document.getElementById('unifi-cred-user').value.trim(),
        password: document.getElementById('unifi-cred-pass').value,
    };
    const r = await apiFetch('/api/integrations/unifi/credentials', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({}));
    if (r.ok) {
        closeUnifiCredsModal();
        unifiLoaded = false; loadUnifiOnce();
        alert(j.credentials_configured ? 'Credentials saved' : 'Credentials cleared');
    } else { alert('Could not save credentials: ' + (detailText(j.detail) || r.status)); }
}

async function unifiTest(btn) {
    const el = document.getElementById('unifi-status');
    btn.disabled = true; el.textContent = 'Testing connection…';
    try {
        const r = await apiFetch('/api/integrations/unifi/test', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        el.textContent = r.ok ? j.message : ('Test failed: ' + (detailText(j.detail) || r.status));
    } finally { btn.disabled = false; }
}
// The gateway's certificate is pinned on the first successful test; after
// the operator replaces the certificate on purpose, this forgets the pin and
// pins whatever the gateway presents now. Deliberate, never automatic.
async function unifiTrustCert(btn) {
    if (!confirm('Forget the pinned gateway certificate and trust the one the gateway presents now?\n\nOnly do this if YOU replaced the gateway’s certificate.')) return;
    const el = document.getElementById('unifi-status');
    btn.disabled = true; el.textContent = 'Re-testing and pinning the new certificate…';
    try {
        const r = await apiFetch('/api/integrations/unifi/trust-certificate', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        el.textContent = r.ok ? j.message : ('Could not pin: ' + (detailText(j.detail) || r.status));
    } finally { btn.disabled = false; }
}

async function unifiPush(btn) {
    const el = document.getElementById('unifi-status');
    btn.disabled = true;
    try {
        // Save the visible form first: an operator who set the toggle but
        // not Save got "enable the integration first" from a form that
        // LOOKED enabled. What you see is what gets pushed.
        if (!await unifiSave(true)) return;
        el.textContent = 'Pushing… (a large tier can take a minute)';
        const r = await apiFetch('/api/integrations/unifi/push', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        if (r.ok) {
            const s = j.summary;
            el.textContent = 'Pushed ' + s.entries.toLocaleString() + ' entries into ' + s.groups +
                ' group(s): ' + s.created + ' created, ' + s.updated + ' updated, ' +
                s.unchanged + ' unchanged, ' + s.emptied + ' emptied' + unifiCapNote(s) +
                '. Now reference the groups in a UDM block rule.';
        } else { el.textContent = 'Push failed: ' + (detailText(j.detail) || r.status); }
    } finally { btn.disabled = false; }
}

// ---- CrowdSec integration panel (v2.5.0) ----
// Same shape as the UniFi panel. Everything the LAPI or the server says is
// rendered with textContent (error strings can carry LAPI-controlled text).
let csLoaded = false;

function csRenderStatus(s) {
    const el = document.getElementById('cs-status');
    if (!el) return;
    const parts = [];
    parts.push(s.machine_configured ? 'Publish login ✓' : 'Publish login not set');
    parts.push(s.bouncer_configured ? 'Bouncer key ✓' : 'Bouncer key not set');
    const btn = document.getElementById('cs-creds-btn');
    if (btn) btn.textContent = (s.machine_configured || s.bouncer_configured)
        ? 'Credentials ✓' : 'Set credentials';
    const last = s.last_push;
    if (last && last.at) {
        const at = new Date(last.at).toLocaleString();
        if (last.error) parts.push('Last publish FAILED ' + at + ': ' + last.error +
            (last.live_scenario ? ' (the previous list is still enforced)' : ''));
        else if (last.summary) parts.push('Last publish ' + at + ': ' +
            last.summary.entries.toLocaleString() + ' ' + last.summary.tier + '-tier IPs, ' +
            last.summary.duration_h + 'h decisions' + refusedNote(last.summary));
    } else { parts.push('Not published yet'); }
    const guard = guardNote(s.ownership_guard);
    if (guard) parts.push(guard);
    el.textContent = parts.join(' · ');
}

async function loadCsOnce() {
    if (csLoaded) return;
    csLoaded = true;
    try {
        const r = await apiFetch('/api/integrations/crowdsec');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const s = await r.json();
        document.getElementById('cs-enabled').checked = !!s.enabled;
        document.getElementById('cs-lapi').value = s.lapi_url || '';
        document.getElementById('cs-tier').value = s.tier || 'medium';
        document.getElementById('cs-duration').value = s.duration_hours || 24;
        document.getElementById('cs-console').value = s.console_integration_id || '';
        markSaved(document.getElementById('crowdsec-panel'));
        csRenderStatus(s);
    } catch (e) {
        csLoaded = false;
        const el = document.getElementById('cs-status');
        if (el) el.textContent = 'Could not load settings: reopen to retry.';
    }
}
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('crowdsec-panel');
    if (box) box.addEventListener('toggle', () => { if (box.open) loadCsOnce(); });
});

async function csSave(quiet) {
    const body = {
        enabled: document.getElementById('cs-enabled').checked,
        lapi_url: document.getElementById('cs-lapi').value.trim(),
        tier: document.getElementById('cs-tier').value,
        duration_hours: parseInt(document.getElementById('cs-duration').value, 10) || 24,
        console_integration_id: document.getElementById('cs-console').value.trim(),
    };
    const r = await apiFetch('/api/integrations/crowdsec', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { alert('Could not save: ' + (detailText(j.detail) || r.status)); return false; }
    markSaved(document.getElementById('crowdsec-panel'));
    csRenderStatus(j);
    if (j.credentials_cleared) {
        alert('The LAPI address changed, so the saved CrowdSec credentials were cleared '
            + '(they were bound to the old one). Re-enter them with "Set credentials".');
    } else if (!quiet) { alert('CrowdSec settings saved'); }
    return true;
}

function _csCredFields() {
    return ['cs-cred-machine', 'cs-cred-pass', 'cs-cred-bouncer'].map(id => document.getElementById(id));
}
function openCsCredsModal() {
    _csCredFields().forEach(f => { f.value = ''; });
    openModal('cs-creds-modal');
    _csCredFields()[0].focus();
}
function closeCsCredsModal() {
    _csCredFields().forEach(f => { f.value = ''; });   // never linger in the DOM
    closeModal('cs-creds-modal');
}
async function _postCsCreds(body) {
    const r = await apiFetch('/api/integrations/crowdsec/credentials', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { alert('Could not save credentials: ' + (detailText(j.detail) || r.status)); return; }
    closeCsCredsModal();
    csLoaded = false; loadCsOnce();
}
async function saveCsCreds() {
    const [m, p, b] = _csCredFields();
    const body = {};                       // empty field = leave unchanged
    if (m.value.trim()) body.machine_id = m.value.trim();
    if (p.value) body.machine_password = p.value;
    if (b.value.trim()) body.bouncer_key = b.value.trim();
    if (!Object.keys(body).length) { closeCsCredsModal(); return; }
    await _postCsCreds(body);
}
async function csClearCreds() {
    if (!confirm('Clear the saved CrowdSec machine login and bouncer key?')) return;
    await _postCsCreds({machine_id: '', machine_password: '', bouncer_key: ''});
}

async function csTest(btn) {
    const el = document.getElementById('cs-status');
    btn.disabled = true; el.textContent = 'Testing…';
    try {
        const r = await apiFetch('/api/integrations/crowdsec/test', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        el.textContent = r.ok ? ((j.ok ? '✓ ' : '✗ ') + j.message) : ('Test failed: ' + (detailText(j.detail) || r.status));
    } finally { btn.disabled = false; }
}

async function csPush(btn) {
    const el = document.getElementById('cs-status');
    btn.disabled = true;
    try {
        if (!await csSave(true)) return;
        el.textContent = 'Publishing…';
        const r = await apiFetch('/api/integrations/crowdsec/push', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        if (r.ok) {
            const s = j.summary;
            el.textContent = 'Published ' + s.entries.toLocaleString() + ' ' + s.tier +
                '-tier IPs as ' + s.scenario + ' (' + s.expired_previous.toLocaleString() +
                ' from the previous publish expired). Your bouncers pick them up on their next pull.';
        } else { el.textContent = 'Publish failed: ' + (detailText(j.detail) || r.status); }
    } finally { btn.disabled = false; }
}

// ---- System panel actions ----
async function backupNow(btn) {
    const el = document.getElementById('system-status');
    btn.disabled = true; el.textContent = 'Backing up…';
    try {
        const r = await apiFetch('/api/backup', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        el.textContent = r.ok ? 'Backup written.' : ('Backup failed: ' + (detailText(j.detail) || r.status));
    } finally { btn.disabled = false; }
}
async function recalcNow(btn) {
    const el = document.getElementById('system-status');
    btn.disabled = true; el.textContent = 'Recalculating every score (can take a minute on a large corpus)…';
    try {
        const r = await apiFetch('/api/recalculate-scores', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        el.textContent = r.ok ? ('Recalculated ' + Number(j.recalculated).toLocaleString() + ' indicators.')
                              : ('Recalculate failed: ' + (detailText(j.detail) || r.status));
    } finally { btn.disabled = false; }
}

// ---- Views (v2.5 shell) ----------------------------------------------------
// One page, five views; the hash names the view. The inline script in
// dashboard.html already picked the first one before paint.
const VIEWS = ['guide', 'lists', 'applications', 'feeds', 'integrations', 'system'];
function showView(v, focus) {
    const root = document.documentElement;
    if (!root.hasAttribute('data-view')) return;          // not the dashboard page
    // Empty or unknown hash (Back to the bare URL): show the page's default
    // view, the same rule the inline picker in dashboard.html applies.
    if (VIEWS.indexOf(v) < 0) v = typeof window.tfmDefaultView === 'function' ? window.tfmDefaultView() : 'lists';
    if (root.getAttribute('data-view') !== v) window.scrollTo(0, 0);
    root.setAttribute('data-view', v);
    if (v === 'integrations') { loadUnifiOnce(); loadCsOnce(); }
    if (v === 'applications') { loadApplications(); }
    if (focus) {
        const h = document.querySelector('#view-' + v + ' h1');
        if (h) { h.setAttribute('tabindex', '-1'); h.focus({preventScroll: true}); }
    }
}
window.addEventListener('hashchange', () => {
    showView((location.hash || '').replace('#', '').split('/')[0], true);
    railShowCurrent();
});
// On a phone the rail is a sideways strip with its scrollbar hidden, and
// "Connect"/"System" sat off-screen with nothing to say so (QA, 2026-09-27):
// fade the edge that has more, and keep the current view's link in sight.
function railFade() {
    const rail = document.querySelector('.rail');
    if (!rail) return;
    rail.classList.toggle('more-start', rail.scrollLeft > 2);
    rail.classList.toggle('more-end', rail.scrollLeft + rail.clientWidth < rail.scrollWidth - 2);
}
function railShowCurrent() {
    const v = document.documentElement.getAttribute('data-view');
    const link = v && document.querySelector('.rail-link[data-view="' + v + '"]');
    if (link && link.scrollIntoView) link.scrollIntoView({block: 'nearest', inline: 'nearest'});
    railFade();
}
document.addEventListener('DOMContentLoaded', () => {
    const rail = document.querySelector('.rail');
    if (!rail) return;
    rail.addEventListener('scroll', railFade, {passive: true});
    window.addEventListener('resize', railFade);
    railShowCurrent();
});
document.addEventListener('DOMContentLoaded', () => {
    const v = document.documentElement.getAttribute('data-view');
    if (!v) return;
    // A view restored after a reload (reloadPage) gets its hash back, so the
    // address bar and the Back button agree with what is on screen.
    if (!location.hash && v !== 'lists' && v !== 'guide') history.replaceState(null, '', '#' + v);
    showView(v, false);
});
// "I'm set up": the full dashboard becomes the default; Guide stays in the rail.
function leaveGuide() {
    try { localStorage.setItem('tfm.guide', 'dismissed'); } catch (e) {}
    location.hash = 'lists';
}
// "/" jumps to the lookup box, unless the operator is typing somewhere.
document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    if (document.querySelector('.modal-overlay.open')) return;   // the dialog owns the keyboard
    const t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    const box = document.getElementById('lookup-ip');
    if (box) { e.preventDefault(); box.focus(); }
});

// ---- Host check (DNS-rebinding allowlist) ----------------------------------
// OFF unless the operator switches it on (maintainer, 2026-09-23): an
// upgrade never starts refusing names. Names can be saved without switching
// it on, which is what the first-run guide does for a DNS name that may not
// resolve yet. Hostnames come from request headers (attacker-influenced) and
// DNS answers: esc() always.
let hostState = null;
async function loadHostCheck() {
    if (!document.getElementById('hostnames-body') && !document.getElementById('step-name')) return;
    try {
        const r = await apiFetch('/api/host-check');
        if (!r.ok) return;
        hostState = await r.json();
    } catch (e) { return; }
    renderHostCheck();
}
function _hostPost(allowed, enforce) {
    const body = {allowed: allowed};
    if (enforce !== undefined) body.enforce = enforce;
    return apiFetch('/api/host-check', {method: 'POST', headers: {'Content-Type': 'application/json'},
                                        body: JSON.stringify(body)});
}
function _chip(host, removable) {
    return '<span class="host-chip' + (removable ? '' : ' seen') + '">' + esc(host) +
        (removable ? '<button type="button" aria-label="Remove ' + esc(host) + '" data-rm="' + esc(host) + '">×</button>'
                   : '<button type="button" aria-label="Add ' + esc(host) + '" data-add="' + esc(host) + '">+</button>') +
        '</span>';
}
function _enforceSwitch(id, s) {
    const canLock = s.configured.length > 0 || !s.current_is_ip;
    return '<label class="enforce-row"><span class="switch"><input type="checkbox" id="' + id + '"' +
        (s.locked ? ' checked' : '') + (canLock ? '' : ' disabled') + ' onchange="setHostEnforce(this)"><span></span></span>' +
        '<span><b>Only answer to these names</b> (host check). ' +
        (canLock ? 'Off by default. When on, any other name is refused; the IP address still works.'
                 : 'Add a name first: the IP address you are using always works, so there is nothing to lock yet.') +
        '</span></label>';
}
function renderHostCheck() {
    const s = hostState;
    if (!s) return;
    const env = s.env.length
        ? '<p class="hint">Always enforced by <code>TFM_ALLOWED_HOSTS</code>: ' + s.env.map(esc).join(', ') + '</p>' : '';
    const saved = s.configured.length
        ? '<div class="host-names">' + s.configured.map(h => _chip(h, true)).join('') + '</div>'
        : '<p class="muted">No names saved.</p>';
    const seen = s.seen.length
        ? '<p class="hint" style="margin:8px 0 2px">Also reached as (not saved):</p><div class="host-names">' +
          s.seen.map(e => _chip(e.host, false)).join('') + '</div>' : '';
    const sys = document.getElementById('hostnames-body');
    if (sys) {
        sys.innerHTML = '<p><b class="' + (s.mode === 'enforcing' ? 'ok-text' : '') + '">' +
            (s.mode === 'enforcing' ? 'On: only the names below (and the IP address) reach the dashboard.'
                                    : 'Off: the dashboard answers to any name.') + '</b></p>' +
            env + saved + seen + _enforceSwitch('host-enforce-system', s);
    }
    const step = document.getElementById('step-name');
    if (step) {
        const done = s.configured.length > 0 || s.env.length > 0;
        step.classList.toggle('done', done);
        let html = '';
        if (s.configured.length) html += '<div class="host-names">' + s.configured.map(h => _chip(h, true)).join('') + '</div>';
        if (!s.current_is_ip && s.configured.indexOf(s.current_host) < 0 && s.env.indexOf(s.current_host) < 0) {
            html += '<p>You are using <code>' + esc(s.current_host) + '</code> right now. ' +
                '<button type="button" class="mini-btn" data-add="' + esc(s.current_host) + '">Save it</button></p>';
        }
        if (s.configured.length || !s.current_is_ip) html += _enforceSwitch('host-enforce-guide', s);
        let slot = document.getElementById('guide-name-state');
        if (!slot) {
            slot = document.createElement('div');
            slot.id = 'guide-name-state';
            slot.className = 'step-body';
            slot.style.gap = '8px';
            step.querySelector('.name-form').before(slot);
        }
        slot.innerHTML = html;
        const count = document.getElementById('guide-done');
        if (count) count.textContent = String(parseInt(count.dataset.serverDone, 10) + (done ? 1 : 0));
    }
    document.querySelectorAll('[data-rm]').forEach(b => { b.onclick = () => removeHostName(b.dataset.rm); });
    document.querySelectorAll('[data-add]').forEach(b => { b.onclick = () => saveHostName(b.dataset.add); });
}
async function saveHostName(name) {
    const names = (hostState ? hostState.configured : []).concat([name]);
    const r = await _hostPost(names);          // enforce omitted: the switch stays as it is
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { alert('Could not save: ' + (detailText(j.detail) || r.status)); return false; }
    hostState = j; renderHostCheck();
    return true;
}
async function removeHostName(name) {
    const names = (hostState ? hostState.configured : []).filter(h => h !== name);
    const r = await _hostPost(names);
    const j = await r.json().catch(() => ({}));
    if (r.ok) { hostState = j; renderHostCheck(); } else alert('Could not save: ' + (detailText(j.detail) || r.status));
}
async function setHostEnforce(box) {
    const s = hostState;
    if (!s) return;
    if (box.checked) {
        const names = s.configured.slice();
        if (!s.current_is_ip && names.indexOf(s.current_host) < 0) names.push(s.current_host);
        if (!confirm('Only answer to these names?\n\n  ' + names.join('\n  ') +
                     '\n\nAny other name will be refused. The IP address always works, and list URLs, ' +
                     'TAXII and health checks are never affected.')) { box.checked = false; return; }
    }
    const r = await _hostPost(s.configured, box.checked);
    const j = await r.json().catch(() => ({}));
    if (r.ok) { hostState = j; renderHostCheck(); }
    else { box.checked = !box.checked; alert('Could not save: ' + (detailText(j.detail) || r.status)); }
}
// "Check & add": resolve the name (a DNS lookup only, server-side), say
// whether it points at this server, then save it WITHOUT switching the
// host check on. A name that doesn't resolve yet is saved too: the guide
// is exactly where an operator adds the record they are about to create.
// Dashboard sign-in (System view). The response never carries a password or
// hash; a reload makes the browser ask for the new sign-in.
async function saveSignin(e) {
    e.preventDefault();
    const out = document.getElementById('si-result');
    const pass = document.getElementById('si-pass').value;
    if (pass !== document.getElementById('si-pass2').value) {
        out.textContent = 'The two new passwords are different.';
        return false;
    }
    const cur = document.getElementById('si-current');
    const body = {username: document.getElementById('si-user').value.trim(), password: pass,
                  current_password: cur ? cur.value : ''};
    try {
        const r = await apiFetch('/api/dashboard-auth', {method: 'POST',
            headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        const j = await r.json().catch(() => ({}));
        if (!r.ok) { out.textContent = detailText(j.detail) || ('Could not save (HTTP ' + r.status + ')'); return false; }
    } catch (err) { out.textContent = 'Could not save the sign-in.'; return false; }
    out.textContent = 'Saved. Your browser will ask you to sign in with it now.';
    setTimeout(reloadPage, 1200);
    return false;
}

async function addHostName(e, where) {
    e.preventDefault();
    const input = document.getElementById(where + '-hostname');
    const out = document.getElementById(where + '-name-result');
    const name = (input.value || '').trim();
    if (!name) return false;
    out.textContent = 'Checking ' + name + '…';
    let res;
    try {
        const r = await apiFetch('/api/host-check/resolve', {method: 'POST',
            headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: name})});
        res = await r.json().catch(() => ({}));
        if (!r.ok) { out.innerHTML = '<span class="warn">' + esc(detailText(res.detail) || ('Error ' + r.status)) + '</span>'; return false; }
    } catch (err) { out.textContent = 'Could not check the name.'; return false; }
    if (!(await saveHostName(res.name))) { out.textContent = ''; return false; }
    input.value = '';
    const n = '<code>' + esc(res.name) + '</code>';
    // Reached over loopback (on the box itself) the current address is no
    // use in a DNS record; firewalls need the LAN address.
    const loop = !res.current_host || /^(localhost|127\.|::1$)/.test(res.current_host);
    const here = loop ? "this server's LAN address" : '<code>' + esc(res.current_host) + '</code>';
    const addrs = (res.addresses || []).map(a => '<code>' + esc(a) + '</code>').join(', ');
    const off = hostState && hostState.mode !== 'enforcing' ? ' Nothing is blocked: the host check is off.' : '';
    let msg;
    if (!res.resolves) {
        msg = '<span class="warn">⚠ ' + n + (res.error === 'timed out' ? ' timed out in DNS.' : ' doesn\'t resolve yet.') +
            '</span> Create an A record for it pointing at ' + here + ' on your DNS server, then run Check again. Saved.' + off;
    } else if (res.matches_current === false) {
        msg = '<span class="warn">⚠ ' + n + ' resolves to ' + addrs + ', not ' + here +
            (loop ? '.' : ', the address you are using now.') + '</span> Firewalls given a URL with this name would poll that box. ' +
            'Check the DNS record. Saved.' + off;
    } else {
        const url = location.protocol + '//' + res.name + (location.port ? ':' + location.port : '') + '/';
        msg = '<span class="ok">✓ ' + n + ' resolves to ' + addrs + (res.matches_current ? ', this server' : '') +
            '.</span> Saved.' + off + ' <a href="' + esc(url) + '">Open the dashboard at ' + esc(res.name) +
            '</a> so the list URLs you copy use the name.';
    }
    out.innerHTML = msg;
    return false;
}
document.addEventListener('DOMContentLoaded', loadHostCheck);

// ---- Applications (issue #26): vendor allow-lists --------------------------
// Rows are re-fetched on every visit to the view; there are a handful of
// lists and the pending/approve state must never be stale when clicked.
let appsLoaded = false;
// Catalog view state survives the re-render after every toggle or refresh.
const catState = {vendor: null, group: null, filter: ''};
let catData = null;
let appRows = [];

function appBaseUrl() {
    return (typeof window !== 'undefined' && window.tfmFeedBase) || location.origin;
}

async function loadApplications() {
    try {
        const r = await apiFetch('/api/applications');
        if (r.ok) {
            const j = await r.json();
            appRows = j.applications || [];
            appsLoaded = true;
        }
    } catch (e) { /* offline / auth: the view stays empty, message row says it */ }
    try {
        const r = await apiFetch('/api/applications/catalog');
        catData = r.ok ? await r.json() : null;
    } catch (e) { catData = null; /* catalog is an offer; your own lists still work */ }
    renderCatalog();
    renderApplications(appRows);
}

// "12m ago" from a stored ISO stamp (the table used to print it raw).
function appAgo(iso) {
    const t = Date.parse(iso || '');
    if (Number.isNaN(t)) return '—';
    const m = Math.max(0, Math.round((Date.now() - t) / 60000));
    if (m < 1) return 'just now';
    if (m < 120) return m + 'm ago';
    if (m < 48 * 60) return Math.round(m / 60) + 'h ago';
    return Math.round(m / 1440) + 'd ago';
}

// A per-list status as the Feeds table shows one: problems in amber.
function appStatus(r) {
    if (r.pending) return '<span class="warn">held for approval</span>';
    const s = r.last_status || '';
    if (!s) return '<span class="muted">never fetched</span>';
    if (/^(error|held)/.test(s)) return '<span class="warn">' + esc(s) + '</span>';
    if (s === 'not-modified') return '<span class="ok-text">ok</span> <span class="muted">(unchanged)</span>';
    return '<span class="ok-text">' + esc(s) + '</span>';
}

function appUrlCell(name) {
    return '<div class="url-row"><input class="url-box" type="text" readonly value="' +
        esc(appBaseUrl() + '/lists/' + encodeURIComponent(name) + '.txt') +
        '" onclick="this.select()" aria-label="' + esc(name) + ' list URL">' +
        '<button class="copy-btn" type="button" onclick="copyUrl(this)">Copy</button></div>';
}

// Tab order inside a vendor: the "all" view first, then as published.
function catGroups(rows) {
    const seen = [];
    rows.forEach(r => { if (!seen.includes(r.group || '')) seen.push(r.group || ''); });
    return seen.sort((a, b) => (/^All /.test(b) ? 1 : 0) - (/^All /.test(a) ? 1 : 0));
}

function renderCatalog() {
    const host = document.getElementById('apps-catalog');
    if (!host) return;
    const c = catData;
    if (!c) { host.innerHTML = '<p class="muted">The catalog couldn\'t be loaded. Your own lists below still work.</p>'; return; }
    if (c.disabled) {
        host.innerHTML = '<p class="muted">The catalog is switched off on this server (<code>app_catalog.enabled</code>). ' +
            'Your own lists below still work.</p>';
        return;
    }
    const rows = c.catalog || [];
    if (!rows.length) {
        host.innerHTML = '<p class="muted">' + (c.error
            ? 'The catalog isn\'t available: ' + esc(c.error) + '. Your own lists below still work.'
            : 'No catalog lists have been published yet.') + '</p>';
        return;
    }
    const vendors = [...new Set(rows.map(r => r.vendor))].sort((a, b) => a.localeCompare(b));
    if (!vendors.includes(catState.vendor)) catState.vendor = vendors[0];
    const onCount = v => rows.filter(r => r.vendor === v && r.enabled).length;
    const nav = '<nav class="cat-nav" aria-label="Vendors">' +
        '<select class="cat-select" aria-label="Vendor">' + vendors.map(v =>
            '<option value="' + esc(v) + '"' + (v === catState.vendor ? ' selected' : '') + '>' + esc(v) +
            (onCount(v) ? ' (' + onCount(v) + ' on)' : '') + '</option>').join('') + '</select>' +
        '<ul>' + vendors.map(v =>
            '<li><button type="button" class="cat-v' + (v === catState.vendor ? ' active' : '') +
            '" data-vendor="' + esc(v) + '"' + (v === catState.vendor ? ' aria-current="true"' : '') + '>' +
            '<span>' + esc(v) + '</span>' + (onCount(v) ? '<span class="cat-count">' + onCount(v) + ' on</span>' : '') +
            '</button></li>').join('') + '</ul></nav>';
    const vrows = rows.filter(r => r.vendor === catState.vendor);
    const groups = catGroups(vrows);
    if (!groups.includes(catState.group)) catState.group = groups[0];
    const info = (c.vendors || {})[catState.vendor] || {};
    let panel = '<div class="cat-panel"><h3>' + esc(catState.vendor) + '</h3>' +
        (info.description ? '<p class="hint">' + esc(info.description) + '</p>' : '') +
        (info.docs ? '<p class="cat-docs"><a href="' + esc(info.docs) + '" target="_blank" rel="noopener noreferrer">' +
            esc(catState.vendor) + ' documentation: what to allow ↗</a></p>' : '');
    if (groups.length > 1) {
        panel += '<div class="cat-tabs" role="tablist">' + groups.map(g =>
            '<button type="button" role="tab" class="cat-tab' + (g === catState.group ? ' active' : '') +
            '" aria-selected="' + (g === catState.group) + '" data-group="' + esc(g) + '">' + esc(g) + '</button>').join('') + '</div>';
    }
    const grows = vrows.filter(r => (r.group || '') === catState.group);
    if (grows.length > 12) {
        panel += '<input class="cat-filter" type="search" placeholder="Filter ' + grows.length + ' lists" aria-label="Filter lists" value="' +
            esc(catState.filter) + '">';
    }
    panel += '<table class="feed-table cat-table"><thead><tr><th>List</th><th>Entries</th><th>On</th></tr></thead>' +
        '<tbody>' + catRows(grows) + '</tbody></table>' +
        (c.error ? '<p class="muted">Showing the last catalog loaded; the latest couldn\'t be read (' + esc(c.error) + ').</p>' : '') +
        '</div>';
    // Keep an open URL builder open across the re-render a toggle causes.
    const openUb = [...host.querySelectorAll('details.ub[open]')].map(d => d.dataset.base);
    host.innerHTML = nav + panel;
    host.querySelectorAll('details.ub').forEach(d => { if (openUb.includes(d.dataset.base)) d.open = true; });
}

function catRows(rows) {
    const f = catState.filter.trim().toLowerCase();
    const shown = f ? rows.filter(r => (r.name + ' ' + r.description).toLowerCase().includes(f)) : rows;
    if (!shown.length) return '<tr><td colspan="3" class="muted">No lists match.</td></tr>';
    return shown.map(r => {
        const count = r.enabled && r.local_entries != null ? r.local_entries : r.entries;
        let html = '<tr' + (r.enabled ? ' class="cat-on"' : '') + '><td><b>' + esc(r.name) + '</b>' +
            (r.description ? '<div class="cat-desc">' + esc(r.description) + '</div>' : '') + '</td>' +
            '<td>' + (count ? count.toLocaleString() : '—') + '</td>' +
            (r.conflict
                ? '<td><span class="muted" title="One of your lists is already called ' + esc(r.slug) +
                  '; rename or delete it to use this one">name in use</span></td></tr>'
                : '<td><label class="switch" title="' + (r.enabled ? 'Switch off: stop fetching and serving' : 'Switch on: fetch and serve this list') + '">' +
                  '<input type="checkbox" data-slug="' + esc(r.slug) + '"' + (r.enabled ? ' checked' : '') +
                  ' aria-label="' + esc(r.name) + '"><span></span></label></td></tr>');
        if (r.enabled) {
            const catActions =
                ' <button class="mini-btn" type="button" data-name="' + esc(r.slug) +
                '" onclick="appRefresh(this.dataset.name)">Refresh</button>' +
                (r.pending
                    ? ' <button class="mini-btn" type="button" data-name="' + esc(r.slug) +
                      '" onclick="appPending(this.dataset.name,\'approve\')">Approve</button>' +
                      ' <button class="mini-btn" type="button" data-name="' + esc(r.slug) +
                      '" onclick="appPending(this.dataset.name,\'reject\')">Discard</button>'
                    : '');
            html += '<tr class="cat-detail"><td colspan="3">' + appUrlCell(r.slug) +
                '<p class="cat-status">' + appStatus(r) + catActions + '</p>' +
                ubBody(appBaseUrl() + '/lists/' + encodeURIComponent(r.slug), 'app') + '</td></tr>';
        }
        return html;
    }).join('');
}

async function catalogToggle(el) {
    const slug = el.dataset.slug;
    const on = el.checked;
    el.disabled = true;
    const res = await apiFetch('/api/applications/catalog/' + encodeURIComponent(slug) + '/toggle',
        {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({enabled: on})});
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
        el.checked = !on;           // the switch shows what is true, not what was asked
        el.disabled = false;
        appMsg(slug + ': ' + detailText(j.detail || 'failed (' + res.status + ')'));
        return;
    }
    appMsg(slug + ': ' + (on ? (j.outcome === 'error' ? 'on, but the first fetch failed' + (j.error ? ' (' + j.error + ')' : '')
                                 : 'on, ' + (j.count != null ? j.count.toLocaleString() + ' entries serving' : j.outcome))
                              : 'off; its URL no longer serves'));
    loadApplications();
}

(function wireCatalog() {
    const host = document.getElementById('apps-catalog');
    if (!host) return;
    host.addEventListener('click', ev => {
        const v = ev.target.closest('.cat-v');
        const t = ev.target.closest('.cat-tab');
        if (v) { catState.vendor = v.dataset.vendor; catState.group = null; catState.filter = ''; renderCatalog(); }
        else if (t) { catState.group = t.dataset.group; catState.filter = ''; renderCatalog(); }
    });
    host.addEventListener('change', ev => {
        if (ev.target.matches('.cat-select')) { catState.vendor = ev.target.value; catState.group = null; catState.filter = ''; renderCatalog(); }
        else if (ev.target.matches('input[data-slug]')) catalogToggle(ev.target);
    });
    host.addEventListener('input', ev => {
        if (!ev.target.matches('.cat-filter')) return;
        catState.filter = ev.target.value;
        const vrows = (catData.catalog || []).filter(r => r.vendor === catState.vendor && (r.group || '') === catState.group);
        host.querySelector('.cat-table tbody').innerHTML = catRows(vrows);
    });
})();

function renderApplications(rows) {
    const tb = document.querySelector('#apps-table tbody');
    const callout = document.getElementById('apps-pending-callout');
    if (!tb) return;
    const held = rows.filter(r => r.pending);
    if (callout) {
        callout.hidden = held.length === 0;
        callout.innerHTML = held.map(r =>
            '<b>' + esc(r.name) + '</b> is holding a refresh that moved too much of ' +
            'the list. Review and approve or discard it in its row.').join('<br>');
    }
    // Catalog lists live in the catalog above (switch, URL, builder); this
    // table is the operator's own. Until the catalog loads, show everything.
    // Only lists that really are the catalog's (same source); a list of the
    // operator's own that merely shares a name stays here.
    const catalogSlugs = new Set(((catData && catData.catalog) || []).filter(r => r.adopted).map(r => r.slug));
    const own = rows.filter(r => !catalogSlugs.has(r.name));
    if (!own.length) {
        tb.innerHTML = '<tr><td colspan="6" class="muted">None yet. Add one below: any URL that serves a plain list or JSON.</td></tr>';
        return;
    }
    tb.innerHTML = own.map(r => {
        const n = esc(r.name);
        const actions =
            '<button class="mini-btn" type="button" data-name="' + n + '" onclick="appRefresh(this.dataset.name)">Refresh</button> ' +
            (r.pending
                ? '<button class="mini-btn" type="button" data-name="' + n + '" onclick="appPending(this.dataset.name,\'approve\')">Approve</button> ' +
                  '<button class="mini-btn" type="button" data-name="' + n + '" onclick="appPending(this.dataset.name,\'reject\')">Discard</button> '
                : '') +
            '<button class="rm-btn" type="button" data-name="' + n + '" onclick="appDelete(this.dataset.name)">Delete</button>';
        return '<tr><td><b>' + n + '</b><div class="cat-desc"><a href="' + esc(r.source_url || '#') +
            '" target="_blank" rel="noopener noreferrer">source ↗</a></div></td>' +
            '<td>' + (r.entry_count ? r.entry_count.toLocaleString() : '—') + '</td>' +
            '<td title="' + esc(r.last_refresh_at || '') + '">' + appAgo(r.last_refresh_at) + '</td>' +
            '<td>' + appStatus(r) + (r.enabled ? '' : ' <span class="muted">(off)</span>') + '</td>' +
            '<td>' + appUrlCell(r.name) + '</td>' +
            '<td class="app-actions">' + actions + '</td></tr>' +
            '<tr class="ub-tr"><td colspan="6">' +
            ubBody(appBaseUrl() + '/lists/' + encodeURIComponent(r.name), 'app') + '</td></tr>';
    }).join('');
}
async function appRefresh(name) {
    const res = await apiFetch('/api/applications/' + encodeURIComponent(name) + '/refresh',
                               {method: 'POST'});
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
        appMsg(name + ': ' + (detailText(j.detail) || ('refresh failed (' + res.status + ')')));
        return;
    }
    appMsg(name + ': ' + (j.outcome || (j.success ? 'ok' : 'failed')) +
           (j.error ? ' (' + j.error + ')' : ''));
    loadApplications();
}
async function appPending(name, verdict) {
    const res = await apiFetch('/api/applications/' + encodeURIComponent(name) + '/pending/' + verdict,
                               {method: 'POST'});
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
        appMsg(name + ': ' + (detailText(j.detail) || ('action failed (' + res.status + ')')));
        return;
    }
    appMsg(name + ': held refresh ' + (verdict === 'approve' ? 'approved and serving' : 'discarded'));
    loadApplications();
}
async function appDelete(name) {
    if (!confirm('Delete application list ' + name + '? Its served URL will 404.')) return;
    const res = await apiFetch('/api/applications/' + encodeURIComponent(name), {method: 'DELETE'});
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
        appMsg(name + ': ' + (detailText(j.detail) || ('delete failed (' + res.status + ')')));
        return;
    }
    appMsg(name + ' deleted');
    loadApplications();
}
function appMsg(t) {
    const el = document.getElementById('apps-msg');
    if (el) el.textContent = t;
}

// ---- URL builder: "which firewall?" -> the exact list URL --------------------
// One component under every block-list card and every application list
// (<details class="ub" data-ub="ip|domain|app" data-base="…/feeds/high">).
// A preset sets the options a firewall object needs; touching any option
// afterwards makes it Custom. It only composes options the server accepts
// (/feeds: family, hosts, limit; /lists: also kind and wildcards) and reads
// the live size from X-Entry-Count with ?limit=1, sending X-TFM-Probe so the
// probe is not recorded as a poll (that line must only ever show firewalls).
const UB_FORTIGATE_CAP = 131000;   // entries per connector on mid-range models
const UB_PRESETS = {
    ip: [
        {id: 'any', label: 'Any firewall: every entry', opts: {}},
        {id: 'fortigate', label: 'FortiGate: IP address threat feed', opts: {}, cap: UB_FORTIGATE_CAP,
         where: 'Security Fabric › External Connectors › Threat Feeds › IP Address'},
        {id: 'paloalto', label: 'Palo Alto: External Dynamic List (IP)', opts: {},
         where: 'Objects › External Dynamic Lists, type IP List'},
        {id: 'checkpoint', label: 'Check Point: Network Feed', opts: {},
         where: 'a Network Feed object (R81.10 and later), flat list format'},
        {id: 'cisco', label: 'Cisco FMC: Security Intelligence feed', opts: {},
         where: 'Objects › Security Intelligence › Network Lists and Feeds'},
        {id: 'sophos', label: 'Sophos Firewall: third-party threat feed', opts: {family: '4', hosts: true},
         where: 'Active threat response › Third-party threat feeds (single IPv4 addresses; networks and IPv6 are left out)'},
        {id: 'pf4', label: 'pfSense / pfBlockerNG: IPv4', opts: {family: '4'},
         where: 'pfBlockerNG › IP › IPv4, or a URL Table (IPs) alias'},
        {id: 'pf6', label: 'pfSense / pfBlockerNG: IPv6', opts: {family: '6'},
         where: 'pfBlockerNG › IP › IPv6'},
    ],
    domain: [
        {id: 'any', label: 'Any DNS filter: every entry', opts: {}},
        {id: 'fortigate', label: 'FortiGate: domain threat feed', opts: {}, cap: UB_FORTIGATE_CAP,
         where: 'External Connectors › Threat Feeds › Domain Name, then a DNS Filter profile'},
        {id: 'paloalto', label: 'Palo Alto: External Dynamic List (domain)', opts: {},
         where: 'Objects › External Dynamic Lists, type Domain List'},
        {id: 'cisco', label: 'Cisco FMC: DNS Security Intelligence feed', opts: {},
         where: 'Objects › Security Intelligence › DNS Lists and Feeds'},
        {id: 'pihole', label: 'Pi-hole / AdGuard Home: blocklist', opts: {},
         where: 'the blocklist (adlist) settings'},
    ],
    app: [
        {id: 'any', label: 'Any firewall: every entry', opts: {}},
        {id: 'fortigate-ip', label: 'FortiGate: IP address feed', opts: {kind: 'ip'}, cap: UB_FORTIGATE_CAP,
         where: 'External Connectors › Threat Feeds › IP Address, used as an address in a policy'},
        {id: 'fortigate-dns', label: 'FortiGate: domain feed (DNS filter)', opts: {kind: 'domain'}, cap: UB_FORTIGATE_CAP,
         where: 'External Connectors › Threat Feeds › Domain Name, allowed in a DNS Filter profile'},
        {id: 'paloalto-ip', label: 'Palo Alto: External Dynamic List (IP)', opts: {kind: 'ip'},
         where: 'Objects › External Dynamic Lists, type IP List'},
        {id: 'paloalto-domain', label: 'Palo Alto: External Dynamic List (domain)', opts: {kind: 'domain'},
         where: 'Objects › External Dynamic Lists, type Domain List'},
        {id: 'checkpoint', label: 'Check Point: Network Feed', opts: {kind: 'ip'},
         where: 'a Network Feed object (R81.10 and later), flat list format'},
        {id: 'pf4', label: 'pfSense / OPNsense: IPv4 alias', opts: {kind: 'ip', family: '4'},
         where: 'a URL Table (IPs) alias'},
        {id: 'pf6', label: 'pfSense / OPNsense: IPv6 alias', opts: {kind: 'ip', family: '6'},
         where: 'a URL Table (IPs) alias'},
    ],
};
const UB_DEFAULTS = {preset: 'any', kind: '', family: '', hosts: false, wildcards: 'keep', limit: '', fmt: 'txt'};
let ubSeq = 0;

function ubSeg(name, label, current, choices) {
    return '<div class="ub-field"><span>' + label + '</span><div class="ub-seg" role="radiogroup" aria-label="' + label + '">' +
        choices.map(([v, t]) => '<label><input type="radio" name="' + name + '" data-k="' + name.split('-')[0] +
            '" value="' + v + '"' + (v === current ? ' checked' : '') + '>' + t + '</label>').join('') +
        '</div></div>';
}

function ubRender(box) {
    const mode = box.dataset.ub;
    const s = box._ub;
    const id = box._ubId;
    const presets = UB_PRESETS[mode];
    let html = '<div class="ub-field"><label for="ubp-' + id + '">Firewall</label><select id="ubp-' + id + '" data-k="preset">' +
        presets.map(p => '<option value="' + p.id + '"' + (p.id === s.preset ? ' selected' : '') + '>' + esc(p.label) + '</option>').join('') +
        '<option value="custom"' + (s.preset === 'custom' ? ' selected' : '') + '>Custom</option></select></div>';
    if (mode === 'app') {
        html += '<div class="ub-kind-opt">' + ubSeg('kind-' + id, 'Entries', s.kind,
                      [['', 'All'], ['ip', 'IPs'], ['domain', 'Domains'], ['url', 'URLs']]) + '</div>';
    }
    if (mode !== 'domain') {
        html += '<div class="ub-ip-opts">' +
            '<div class="ub-family-opt">' +
            ubSeg('family-' + id, 'IP version', s.family, [['', 'Both'], ['4', 'IPv4'], ['6', 'IPv6']]) +
            '</div>' +
            '<label class="ub-check ub-hosts-opt"><input type="checkbox" data-k="hosts"' + (s.hosts ? ' checked' : '') +
            '> Single IPs only (skip CIDRs)</label></div>';
    }
    html += '<div class="ub-row2">';
    if (mode === 'app') {
        html += '<div class="ub-field ub-wild-opt"><label for="ubw-' + id + '">Wildcards</label><select id="ubw-' + id + '" data-k="wildcards">' +
            [['keep', 'Keep *.domain'], ['drop', 'Skip *.domain']]
                .map(([v, t]) => '<option value="' + v + '"' + (v === s.wildcards ? ' selected' : '') + '>' + t + '</option>').join('') +
            '</select></div>';
    }
    html += '<div class="ub-field"><label for="ubl-' + id + '">Max entries</label><input id="ubl-' + id +
        '" type="number" min="1" step="1" inputmode="numeric" placeholder="all" data-k="limit" value="' + esc(s.limit) + '"></div>';
    html += '<div class="ub-field"><label for="ubf-' + id + '">Format</label><select id="ubf-' + id + '" data-k="fmt">' +
        ['txt', 'csv', 'json'].map(f => '<option value="' + f + '"' + (f === s.fmt ? ' selected' : '') + '>.' + f + '</option>').join('') +
        '</select></div></div>';
    html += '<div class="url-row"><input class="url-box" type="text" readonly onclick="this.select()" aria-label="Built URL">' +
        '<a class="open-btn" target="_blank" rel="noopener">Open</a>' +
        '<button class="copy-btn" type="button" onclick="copyUrl(this)">Copy</button></div>' +
        '<p class="ub-note" aria-live="polite"></p><p class="ub-where"></p>';
    box.querySelector('.ub-body').innerHTML = html;
    ubUpdate(box);
}

function ubApplyVisibility(box) {
    const mode = box.dataset.ub;
    const s = box._ub;
    const ipOpts = box.querySelector('.ub-ip-opts');
    const wildOpt = box.querySelector('.ub-wild-opt');
    if (ipOpts) ipOpts.hidden = mode === 'app' && (s.kind === 'domain' || s.kind === 'url');
    if (wildOpt) wildOpt.hidden = mode === 'app' && (s.kind === 'ip' || s.kind === 'url');
    const sh = box._ubShape;
    if (mode !== 'app' || !sh) return;
    const ipTotal = (sh.ipv4 || 0) + (sh.ipv6 || 0);
    const total = ipTotal + (sh.domains || 0) + (sh.urls || 0);
    if (total === 0) return;

    const hasIp = ipTotal > 0;
    const kinds = (hasIp ? 1 : 0) + (sh.domains > 0 ? 1 : 0) + (sh.urls > 0 ? 1 : 0);
    const kindOpt = box.querySelector('.ub-kind-opt');
    if (kindOpt) {
        kindOpt.hidden = kinds <= 1;
        const hideChoice = (val, dis) => {
            const el = kindOpt.querySelector('input[data-k="kind"][value="' + val + '"]');
            if (el && el.parentElement) el.parentElement.hidden = dis;
        };
        hideChoice('ip', !hasIp);
        hideChoice('domain', sh.domains === 0);
        hideChoice('url', sh.urls === 0);
    }

    if (ipOpts) {
        ipOpts.hidden = !hasIp || s.kind === 'domain' || s.kind === 'url';
        const famOpt = ipOpts.querySelector('.ub-family-opt');
        if (famOpt) famOpt.hidden = sh.ipv4 === 0 || sh.ipv6 === 0;
        const hostsOpt = ipOpts.querySelector('.ub-hosts-opt');
        if (hostsOpt) hostsOpt.hidden = sh.hosts === 0 || sh.cidrs === 0;
    }

    if (wildOpt) {
        wildOpt.hidden = sh.wildcards === 0 || s.kind === 'ip' || s.kind === 'url';
    }

    const presetSel = box.querySelector('select[data-k="preset"]');
    if (presetSel) {
        const presets = UB_PRESETS.app;
        for (const opt of presetSel.options) {
            const p = presets.find(x => x.id === opt.value);
            if (!p || !p.opts) continue;
            const o = p.opts;
            const inapplicable =
                (o.kind === 'domain' && sh.domains === 0) ||
                (o.kind === 'ip' && !hasIp) ||
                (o.family === '4' && sh.ipv4 === 0) ||
                (o.family === '6' && sh.ipv6 === 0);
            opt.hidden = inapplicable;
            opt.disabled = inapplicable;
        }
    }
}

function ubUrl(box, forCount) {
    const mode = box.dataset.ub;
    const s = box._ub;
    const q = new URLSearchParams();
    const ipAllowed = !(mode === 'app' && (s.kind === 'domain' || s.kind === 'url'));
    const wildAllowed = mode === 'app' && s.kind !== 'ip' && s.kind !== 'url';
    if (mode === 'app' && s.kind) q.set('kind', s.kind);
    if (mode !== 'domain' && ipAllowed && s.family) q.set('family', s.family);
    if (mode !== 'domain' && ipAllowed && s.hosts) q.set('hosts', '1');
    if (wildAllowed && s.wildcards !== 'keep') q.set('wildcards', s.wildcards);
    if (forCount) q.set('limit', '1');
    else if (s.limit) q.set('limit', s.limit);
    const qs = q.toString();
    return box.dataset.base + '.' + (forCount ? 'txt' : s.fmt) + (qs ? '?' + qs : '');
}

function ubUpdate(box) {
    const built = ubUrl(box, false);
    box.querySelector('.url-box').value = built;
    const openBtn = box.querySelector('.open-btn');
    if (openBtn) {
        const u = new URL(built, location.href);
        openBtn.href = u.pathname + u.search;
    }
    ubApplyVisibility(box);
    const preset = UB_PRESETS[box.dataset.ub].find(p => p.id === box._ub.preset);
    box.querySelector('.ub-where').textContent = preset && preset.where ? 'Goes in: ' + preset.where : '';
    clearTimeout(box._ubTimer);
    box._ubTimer = setTimeout(() => ubCount(box, preset), 250);
}

async function ubCount(box, preset) {
    const note = box.querySelector('.ub-note');
    const openBtn = box.querySelector('.open-btn');
    const setOpenDisabled = (dis) => {
        if (!openBtn) return;
        openBtn.classList.toggle('is-empty', dis);
        if (dis) {
            openBtn.setAttribute('aria-disabled', 'true');
            openBtn.setAttribute('tabindex', '-1');
        } else {
            openBtn.removeAttribute('aria-disabled');
            openBtn.removeAttribute('tabindex');
        }
    };
    const probe = ubUrl(box, true);
    // Same-origin path: the card's URL may name the LAN address while this
    // page was loaded by hostname, and a cross-origin probe would fail.
    const u = new URL(probe, location.href);
    let n = null;
    try {
        const r = await fetch(u.pathname + u.search, {headers: {'X-TFM-Probe': '1'}});
        if (probe !== ubUrl(box, true)) return;          // options moved on meanwhile
        const rawShape = r.headers.get('X-List-Shape');
        if (rawShape) {
            try { box._ubShape = JSON.parse(rawShape); } catch (e) {}
            ubApplyVisibility(box);
        }
        if (r.ok) n = parseInt(r.headers.get('X-Entry-Count'), 10);
        else if (r.status === 404) {
            note.textContent = 'This list is not being served (unknown or switched off).';
            note.className = 'ub-note warn';
            setOpenDisabled(true);
            return;
        }
    } catch (e) { /* offline: leave the count out, the URL is still right */ }
    if (n === null || Number.isNaN(n)) { note.textContent = ''; setOpenDisabled(false); return; }
    setOpenDisabled(n === 0);
    const s = box._ub;
    const sh = box._ubShape;
    const limit = s.limit ? parseInt(s.limit, 10) : 0;
    const app = box.dataset.ub === 'app';
    let msg = n.toLocaleString() + ' ' + (n === 1 ? 'entry' : 'entries') + '.';
    let warn = false;
    const filtered = s.kind || s.family || s.hosts || s.wildcards !== 'keep';
    if (n === 0) {
        // Only blame the options when there are some; an empty tier is just empty.
        if (!filtered) {
            msg = 'This list has no entries right now.';
        } else if (s.hosts && sh && sh.hosts === 0 && sh.cidrs > 0) {
            msg = 'CIDR networks only; uncheck "Single IPs only".';
        } else if (s.kind === 'domain' && sh && sh.domains === 0) {
            msg = 'No domain entries in this list.';
        } else if (s.kind === 'url' && sh && sh.urls === 0) {
            msg = 'No URL entries in this list.';
        } else if (s.kind === 'ip' && sh && (sh.ipv4 + sh.ipv6) === 0) {
            msg = 'No IP entries in this list.';
        } else if (s.family === '4' && sh && sh.ipv4 === 0) {
            msg = 'No IPv4 entries in this list.';
        } else if (s.family === '6' && sh && sh.ipv6 === 0) {
            msg = 'No IPv6 entries in this list.';
        } else {
            msg = 'No entries match these options.';
        }
        warn = !!filtered;
    } else if (limit && n > limit) {
        if (app) {
            msg += ' Max entries leaves out ' + (n - limit).toLocaleString() +
                ': this is an allow-list, so whatever is left out stops being allowed.';
            warn = true;
        } else {
            msg += ' The ' + limit.toLocaleString() + ' strongest are served.';
        }
    } else if (preset && preset.cap && n > preset.cap) {
        msg += app
            ? ' That is more than a mid-range FortiGate holds in one list (about ' + preset.cap.toLocaleString() + '); narrow it with the options above.'
            : ' A mid-range FortiGate holds about ' + preset.cap.toLocaleString() + ' per list: set Max entries so it keeps the strongest.';
        warn = true;
    }
    note.textContent = msg;
    note.className = 'ub-note' + (warn ? ' warn' : '');
}

function ubChange(box, el) {
    const k = el.dataset.k;
    if (!k) return;
    if (k === 'preset') {
        const p = UB_PRESETS[box.dataset.ub].find(x => x.id === el.value);
        // A preset is a whole configuration: start from the defaults, keep
        // the operator's size and format choices.
        if (p) box._ub = Object.assign({}, UB_DEFAULTS, {limit: box._ub.limit, fmt: box._ub.fmt}, p.opts, {preset: p.id});
        else box._ub.preset = 'custom';
        ubRender(box);
        return;
    }
    box._ub[k] = el.type === 'checkbox' ? el.checked : el.value;
    if (k !== 'limit' && k !== 'fmt' && box._ub.preset !== 'custom') {
        box._ub.preset = 'custom';
        box.querySelector('[data-k="preset"]').value = 'custom';
    }
    ubUpdate(box);
}

function ubBody(base, mode) {
    // Markup for one builder; base is escaped because it lands in an attribute.
    return '<details class="ub" data-ub="' + mode + '" data-base="' + esc(base) + '">' +
        '<summary>Build a URL for your firewall</summary><div class="ub-body"></div></details>';
}

// <details> toggle does not bubble; a capturing listener still sees it.
document.addEventListener('toggle', (ev) => {
    const box = ev.target;
    if (!(box instanceof HTMLDetailsElement) || !box.classList.contains('ub') || !box.open || box._ub) return;
    box._ub = Object.assign({}, UB_DEFAULTS);
    box._ubId = ++ubSeq;
    ubRender(box);
}, true);
document.addEventListener('change', (ev) => {
    const box = ev.target.closest && ev.target.closest('details.ub');
    if (box && box._ub) ubChange(box, ev.target);
});
document.addEventListener('input', (ev) => {
    const box = ev.target.closest && ev.target.closest('details.ub');
    if (box && box._ub && ev.target.dataset.k === 'limit') ubChange(box, ev.target);
});
document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('apps-add-form');
    if (!form) return;
    form.addEventListener('submit', guardSubmit(async (ev) => {
        ev.preventDefault();
        const fd = new FormData(form);
        const body = {
            name: fd.get('name'), url: fd.get('url'), format: fd.get('format'),
            filter_expr: fd.get('filter_expr') || '',
            update_interval: parseInt(fd.get('update_interval'), 10) || 21600,
        };
        const res = await apiFetch('/api/applications',
            {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        const j = await res.json().catch(() => ({}));
        appMsg(j.message || detailText(j.detail) || ('save failed (' + res.status + ')'));
        if (res.ok) { form.reset(); loadApplications(); }
    }));
});


// The top bar's "new feeds available" link: open Feeds and bring the first
// row awaiting review into view (they sort to the top of their group).
function showPendingFeeds() {
    showView('feeds', false);   // before the scroll, see showMoreFeeds
    setTimeout(() => {
        const row = document.querySelector('tr[data-pending]');
        if (row) row.scrollIntoView({block: 'center'});
    }, 0);
}

// ==================== QUICK BLOCK ====================
// Force pasted addresses onto every IP list. The server decides what may be
// blocked (quick_block.py); this only shows its answer. Everything shown here
// was typed or pasted by someone, so it goes in as text, never as HTML.
let qbState = {entries: [], total: 0, blocked: 0};
let qbSeq = 0, qbTimer = null, qbSure = false, qbChanged = false, qbTicket = 0;
const QB_NAMES = {unifi: 'UniFi', crowdsec: 'CrowdSec'};
const QB_SHOWN = 50;                 // left-out items listed one by one

function qbEl(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
}
function qbCount(n) { return n.toLocaleString('en-US') + (n === 1 ? ' entry' : ' entries'); }

async function qbLoad() {
    const r = await apiFetch('/api/quick-block');
    if (!r.ok) return false;
    qbState = await r.json();
    const s = qbState, btn = document.getElementById('qb-btn');
    btn.textContent = s.total ? 'Quick Block · ' + s.total : 'Quick Block';
    btn.classList.toggle('on', s.total > 0);
    document.getElementById('qb-banner').hidden = !s.total;
    const held = s.total - s.blocked;
    document.getElementById('qb-banner-text').textContent = qbCount(s.blocked) + ' blocked on every list.' +
        (held ? ' ' + held + ' held back by your safety settings.' : '');
    document.querySelectorAll('.lc-qb').forEach(p => {
        p.hidden = !s.blocked;
        p.textContent = '+' + s.blocked.toLocaleString('en-US') + ' from Quick Block';
    });
    return true;
}

function qbShow(pane, title) {
    for (const p of ['paste', 'done', 'manage']) document.getElementById('qb-' + p).hidden = p !== pane;
    document.getElementById('qb-title').textContent = title;
    qbArm(false);
    if (!document.getElementById('qb-modal').classList.contains('open')) openModal('qb-modal');
}
function qbOpen() { if (qbState.total) qbManage(); else qbPaste(); }
function qbPaste() {
    qbShow('paste', 'Quick Block');
    document.getElementById('qb-text').focus();
    qbCheck();
}
function qbClose() {
    qbArm(false);
    qbTicket = 0;                    // stop following the push
    closeModal('qb-modal');
    // The numbers on the cards are server-rendered; get the new ones.
    if (qbChanged && document.querySelector('.lc-qb') && !pageHasUnsavedWork()) reloadPage();
    if (qbChanged && document.getElementById('ind-q')) loadIndicators();
    qbChanged = false;
}

// ---- paste ----
function qbTyped() {
    clearTimeout(qbTimer);
    qbSeq++;                         // an answer about the older text is void
    const go = document.getElementById('qb-go');
    go.disabled = true;
    go.textContent = document.getElementById('qb-text').value.trim() ? 'Checking' : 'Nothing to block yet';
    qbTimer = setTimeout(qbCheck, 250);
}
async function qbCheck() {
    const seq = ++qbSeq, text = document.getElementById('qb-text').value;
    const go = document.getElementById('qb-go'), box = document.getElementById('qb-result');
    if (!text.trim()) {
        box.replaceChildren(); go.disabled = true; go.textContent = 'Nothing to block yet';
        return;
    }
    const r = await apiFetch('/api/quick-block/check', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({text})});
    const j = await r.json().catch(() => ({}));
    if (seq !== qbSeq) return;
    if (!r.ok) {
        box.replaceChildren(qbEl('p', 'qb-err', 'Could not check that: ' + (detailText(j.detail) || r.status)));
        go.disabled = true; go.textContent = 'Nothing to block yet';
        return;
    }
    const out = [];
    const wide = j.ready.filter(e => e.size);
    if (wide.length) {
        out.push(qbEl('h4', 'qb-warn', wide.length === 1 ? 'This is a wide range' : 'These are wide ranges'));
        out.push(qbItems(wide, e => e.value + ' = ' + e.size, () => ''));
    }
    if (j.rejected.length) {
        out.push(qbEl('h4', 'qb-warn', j.rejected.length.toLocaleString('en-US') + ' left out for safety'));
        out.push(qbItems(j.rejected, e => e.value, e => e.reason));
    }
    const v6 = j.ready.filter(e => e.value.includes(':')).length;
    if (v6) out.push(qbEl('p', 'qb-warn', (v6 === 1 ? '1 of these is' : v6.toLocaleString('en-US') + ' of these are') +
        ' IPv6. A firewall that only takes IPv4 may reject the whole list, unless its list URL ends in ?family=4.'));
    const old = j.already.length;
    if (old) out.push(qbEl('p', 'muted', old.toLocaleString('en-US') + ' already in Quick Block. ' +
        (old === 1 ? 'It stays' : 'They stay') + ' on for the time you pick, if that is longer.'));
    box.replaceChildren(...out);
    go.disabled = !j.ready.length && !old;
    go.textContent = j.ready.length ? 'Block ' + j.ready.length.toLocaleString('en-US') + ' now'
        : old ? 'Extend ' + old.toLocaleString('en-US') : 'Nothing to block yet';
}
function qbItems(items, value, why) {
    const ul = qbEl('ul', 'qb-items');
    items.slice(0, QB_SHOWN).forEach(e => {
        const li = qbEl('li');
        li.append(qbEl('span', 'mono', value(e)));
        if (why(e)) li.append(qbEl('span', 'why', why(e)));
        ul.append(li);
    });
    if (items.length > QB_SHOWN) ul.append(qbEl('li', 'muted', 'and ' + (items.length - QB_SHOWN).toLocaleString('en-US') + ' more'));
    return ul;
}
async function qbBlock() {
    const go = document.getElementById('qb-go');
    if (go.disabled) return;
    go.disabled = true; go.textContent = 'Blocking';
    const expires = document.getElementById('qb-expires');
    const r = await apiFetch('/api/quick-block', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({text: document.getElementById('qb-text').value,
                              note: document.getElementById('qb-note').value, expires: expires.value})});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
        await qbCheck();
        document.getElementById('qb-result').prepend(
            qbEl('p', 'qb-err', 'Nothing was changed: ' + (detailText(j.detail) || r.status)));
        return;
    }
    qbChanged = true;
    const until = {never: 'They stay blocked until you remove them.',
                   '24h': 'They come off again in 24 hours.', '7d': 'They come off again in 7 days.'}[expires.value];
    document.getElementById('qb-text').value = '';
    document.getElementById('qb-note').value = '';
    expires.value = '24h';
    document.getElementById('qb-result').replaceChildren();
    document.getElementById('qb-done-until').textContent = until;
    qbShow('done', j.added.length
        ? qbCount(j.added.length) + (j.added.length === 1 ? ' is' : ' are') + ' on every list'
        : qbCount(j.extended.length) + ' extended');
    document.getElementById('qb-title').focus();
    qbFollow(j, 'qb-push');
    qbLoad();
}

// ---- UniFi and CrowdSec: say what really happened ----
async function qbFollow(change, listId) {
    const ul = document.getElementById(listId), ticket = change.push;
    qbTicket = ticket;
    if (!change.connected.length) { ul.replaceChildren(); return; }
    ul.replaceChildren(...change.connected.map(n =>
        qbEl('li', 'muted', QB_NAMES[n] + ': updating. If a feed refresh is running, this waits for it.')));
    while (qbTicket === ticket) {
        await new Promise(res => setTimeout(res, 1000));
        if (qbTicket !== ticket) return;
        const r = await apiFetch('/api/quick-block/push/' + ticket);
        const j = r.ok ? await r.json() : {};
        if (!j.done || qbTicket !== ticket) continue;
        ul.replaceChildren(...change.connected.map(n => {
            const o = j.results[n];
            if (!o) return qbEl('li', 'bad', QB_NAMES[n] + ': no answer, see the server log.');
            if (o.state === 'failed') return qbEl('li', 'bad', QB_NAMES[n] + ': not updated, ' + o.detail + '. It is tried again every 5 minutes.');
            return qbEl('li', o.state === 'ok' ? 'good' : 'part',
                        QB_NAMES[n] + ': updated' + (o.detail ? ', ' + o.detail : '') + '.');
        }));
        return;
    }
}

// ---- manage ----
function qbWhen(iso) {
    return new Date(iso).toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
}
function qbLeft(iso) {
    const m = Math.max(0, Math.round((Date.parse(iso) - Date.now()) / 60000));
    const t = m < 60 ? m + 'm' : m < 2880 ? Math.round(m / 60) + 'h' : Math.round(m / 1440) + 'd';
    return 'expires in ' + t + ' (' + qbWhen(iso) + ')';
}
async function qbManage() {
    qbTicket = 0;
    document.getElementById('qb-push-manage').replaceChildren();
    if (!await qbLoad()) { alert(SERVER_UNREACHABLE); return; }
    if (!qbState.total) { qbPaste(); return; }      // the last one ran out meanwhile
    qbShow('manage', 'Quick Block entries');
    document.getElementById('qb-remove-all').hidden = false;
    qbRenderList();
    document.getElementById('qb-title').focus();
}
function qbRenderList() {
    document.getElementById('qb-list').replaceChildren(...qbState.entries.map(e => {
        const li = qbEl('li'), info = qbEl('span', 'qb-info'), btn = qbEl('button', 'rm-btn', 'Remove');
        info.append(qbEl('span', 'mono', e.value));
        info.append(qbEl('span', 'why', [e.note, 'added ' + qbWhen(e.added_at),
            e.expires_at && qbLeft(e.expires_at)].filter(Boolean).join(' · ')));
        if (e.held) info.append(qbEl('span', 'why qb-warn', 'Not on the lists: held back by your whitelist, never-block list or safety settings'));
        btn.type = 'button';
        btn.setAttribute('aria-label', 'Remove ' + e.value);
        btn.onclick = () => qbRemove('/' + e.id, btn);
        li.append(info, btn);
        return li;
    }));
    qbArm(false);
}
function qbArm(sure) {
    qbSure = sure;
    document.getElementById('qb-remove-all').textContent = sure ? 'Yes, remove all ' + qbState.total : 'Remove all';
}
function qbRemoveAll() {
    if (!qbSure) { qbArm(true); return; }
    qbRemove('', document.getElementById('qb-remove-all'));
}
async function qbRemove(path, btn) {
    btn.disabled = true;
    const r = await apiFetch('/api/quick-block' + path, {method: 'DELETE'});
    const j = await r.json().catch(() => ({}));
    btn.disabled = false;
    // 404: it expired or someone else removed it, which is what was wanted.
    if (!r.ok && r.status !== 404) { alert('Could not remove: ' + (detailText(j.detail) || r.status)); return; }
    qbChanged = true;
    await qbLoad();
    qbRenderList();
    document.getElementById('qb-title').focus();
    if (!qbState.total) document.getElementById('qb-list').replaceChildren(qbEl('li', 'muted', 'Nothing is blocked by Quick Block now.'));
    document.getElementById('qb-remove-all').hidden = !qbState.total;
    if (r.ok && j.push) qbFollow(j, 'qb-push-manage');
}
document.addEventListener('DOMContentLoaded', () => {
    const m = document.getElementById('qb-modal');
    if (!m) return;
    // Both press and release on the backdrop: selecting text in the box and
    // letting go outside it must not close the dialog.
    let downOnBackdrop = false;
    m.addEventListener('mousedown', e => { downOnBackdrop = e.target === m; });
    m.addEventListener('click', e => { if (e.target === m && downOnBackdrop) qbClose(); });
    qbLoad();
});
