// The pages are rendered by the Go server; this only saves what the page
// would otherwise reload for. A form with data-swap="id" is sent in the
// background and the server's answer replaces that element's content; a
// form with data-instant sends each control the moment it changes; an
// element with data-poll="url" refreshes itself every data-every seconds,
// one with data-sync="url" when an action elsewhere on the page answers,
// one with data-fresh="url" when its page is shown again.
//
// Every page lives in this one document (see "pages" below): the menu shows
// another at once, as a program's tabs do. Each page was a document of its
// own, and a tab of the menu took up to half a second to come up.
'use strict';

// Tunnel updates own these small parts. Replacing their parent must keep
// the latest live result instead of restoring the parent's cached status.
let tunnelSnapshot = {};
function paintTunnels(root = document) {
  for (const [selector, key, part] of [
    ['[data-tunnel]', 'tunnel', 'chip'],
    ['[data-tstate]', 'tstate', 'pill'],
  ]) {
    for (const el of root.querySelectorAll(selector)) {
      const html = (tunnelSnapshot[el.dataset[key]] || {})[part];
      if (html !== undefined && el._html !== html) {
        el.innerHTML = html;
        el._html = html;
      }
    }
  }
}
function replacePart(el, html) {
  el.innerHTML = html;
  paintTunnels(el);
  initEntryEditors(el);
}

// Answers can come back out of order: a refresh started before a change
// may land after it and show the state before. Each element keeps the
// number of its latest request, and only that one's answer is shown.
const latest = new WeakMap();
function ticket(el) {
  const n = (latest.get(el) || 0) + 1;
  latest.set(el, n);
  return () => latest.get(el) === n;
}

// Requests to one part go one at a time. Two quick changes sent together
// were served together: the one sent last could be saved first, and its
// answer -- the one shown -- lacked the other change, though the file had
// both. In a queue the last answer comes after every save before it.
const queues = new Map();
function swap(url, body, target, changed, presetOp) {
  const run = () => send(url, body, target, changed, presetOp);
  const p = (queues.get(target) || Promise.resolve()).then(run, run);
  queues.set(target, p);
  return p;
}

function failed(el, text) {
  const m = document.createElement('div');
  m.className = 'msg bad';
  m.textContent = text;
  el.append(m);
}

// All questions and notices belong to the application, not to the browser
// chrome. Besides looking the same as the other dialogs, this keeps the
// wording and buttons in the selected UI language.
function appDialog(text, notice = false) {
  const d = document.getElementById('app-dialog');
  if (!d) return Promise.resolve(notice || false);
  d.querySelector('.app-dialog-text').textContent = text;
  d.querySelector('[data-dialog-cancel]').hidden = notice;
  const ok = d.querySelector('[data-dialog-ok]');
  if (!ok.dataset.label) ok.dataset.label = ok.textContent;
  ok.textContent = notice ? 'OK' : ok.dataset.label;
  d.returnValue = '';
  d.showModal();
  ok.focus();
  return new Promise(resolve => d.addEventListener('close', () => resolve(notice || d.returnValue === 'ok'), {once: true}));
}
window.appDialog = appDialog;

// --- pages ---
// The page asked for comes with the document; the others are fetched right
// after it is drawn, and kept. Each is a section of <main>, one shown at a
// time; the rest are "away": not drawn, but laid out once and kept so
// (content-visibility, see ui.css) -- the verdicts' table of 1700 rows took
// 100 ms to lay out each time it was shown anew.
const main = document.getElementById('pages');
const pageNames = main ? main.dataset.pages.split(' ') : [];
const sections = new Map(), loading = new Map();
let current = main && main.querySelector('section.pg');
if (current) sections.set(current.dataset.page, current);
// what a page's own script does with its section, once it is in the
// document: pageInit[name](section) -- see live.js, verdicts.js. A page
// learns it is shown or left by the events pg:show and pg:hide.
const pageInit = {};

// a part by its id, in the page shown first: two pages may hold the same
// one -- the second tunnel's .conf dialog, on the overview and on its page
function byId(id) {
  const sel = '#' + CSS.escape(id);
  return (current && current.querySelector(sel)) || document.getElementById(id);
}
// whether an element is in a page or a tab not shown
const away = el => !!el.closest('.away');
// in a tab not shown, in whatever page
function tabAway(el) {
  const a = el.closest('.away');
  return !!a && !a.matches('.pg');
}
const period = el => (+el.dataset.every || 5) * 1000;
// fn once the next frame is drawn: what a switch shows comes first, the
// refreshes after it
function afterPaint(fn) { requestAnimationFrame(() => setTimeout(fn, 0)); }

function pageOf(u) {
  const n = u.pathname.slice(1);
  return u.origin === location.origin && pageNames.includes(n) ? n : '';
}

// load: a page's section, fetched once
function load(name) {
  if (sections.has(name)) return Promise.resolve(sections.get(name));
  if (!loading.has(name)) {
    const p = fetch('/frag/' + name + '/content').then(async r => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const html = await r.text();
      const sec = document.createElement('section');
      sec.className = 'pg away';
      sec.dataset.page = name;
      sec.dataset.url = '/' + name;
      replacePart(sec, html);
      regroup(sec);
      main.append(sec);
      sections.set(name, sec);
      // drawn just now: the first refresh is one period away
      const now = Date.now();
      for (const el of sec.querySelectorAll('[data-poll]')) if (!tabAway(el)) due.set(el, now + period(el));
      init(sec);
      warm(sec);
      return sec;
    });
    loading.set(name, p);
    p.catch(() => loading.delete(name));
  }
  return loading.get(name);
}

function init(sec) {
  const f = pageInit[sec.dataset.page];
  if (f) {
    try { f(sec); } catch (e) { console.error(e); }
  }
  for (const el of sec.querySelectorAll('[data-follow]')) if (follows(el, true)) el.scrollTop = el.scrollHeight;
  initEntryEditors(sec);
  // a page's tabs not shown are fetched now, to show at once when picked
  for (const p of sec.querySelectorAll('[data-panels] > [data-poll]')) {
    if (p.childNodes.length) continue;
    due.set(p, Date.now() + period(p));
    poll(p);
  }
}

// A list line and its interpretation stay beside each other. Classification
// comes from the Go parser itself, so imported formats and errors are labelled
// exactly as Save will understand them rather than by a second JS grammar.
function initEntryEditors(root) {
  for (const box of root.querySelectorAll('[data-entry-editor]')) {
    if (box._entryKinds) continue;
    box._entryKinds = true;
    const t = box.querySelector('textarea');
    const side = box.querySelector('.entry-types');
    if (!t || !side) continue;
    const routeSide = box.querySelector('.entry-routes');
    const routeValues = box.querySelector('.route-values');
    const routeTemplate = box.querySelector('.route-options');
    const defaultRoute = box.dataset.default || 'awg1-awg2';
    let oldLines = t.value.replace(/\r/g, '').split('\n');
    let routes = routeValues ? routeValues.value.replace(/\r/g, '').split('\n') : [];
    const stripeRows = () => {
      if (routeSide) box.style.setProperty('--entry-lines', t.value ? oldLines.length : 0);
    };
    const syncRouteValue = () => { if (routeValues) routeValues.value = t.value ? routes.join('\n') : ''; };
    const reconcileRoutes = () => {
      if (!routeValues) return;
      const next = t.value.replace(/\r/g, '').split('\n'), used = new Set(), kept = [];
      for (let i = 0; i < next.length; i++) {
        let at = i < oldLines.length && next[i] === oldLines[i] ? i : -1;
        if (at < 0) at = oldLines.findIndex((line, j) => !used.has(j) && line === next[i]);
        if (at >= 0) used.add(at);
        kept.push(at >= 0 && routes[at] ? routes[at] : defaultRoute);
      }
      oldLines = next; routes = kept; syncRouteValue();
    };
    let timer, serial = 0;
    const draw = rows => {
      side.replaceChildren(...rows.map(row => {
        const line = document.createElement('div');
        if (row.kind === 'blank') return line;
        line.className = row.kind;
        const label = box.dataset[row.kind] || row.kind;
        line.textContent = label + (row.count > 1 ? ' ×' + row.count : '');
        line.title = line.textContent;
        return line;
      }));
      side.scrollTop = t.scrollTop;
      if (routeSide && routeTemplate) {
        routeSide.replaceChildren(...rows.map((row, i) => {
          const line = document.createElement('div');
          if (row.kind === 'blank' || row.kind === 'comment') return line;
          const select = routeTemplate.content.querySelector('select').cloneNode(true);
          select.id = routeSide.id + '-' + (i + 1);
          select.value = routes[i] || defaultRoute;
          select.addEventListener('change', () => { routes[i] = select.value; syncRouteValue(); });
          line.append(select); return line;
        }));
        routeSide.scrollTop = t.scrollTop;
      }
    };
    const classify = async () => {
      const mine = ++serial;
      const r = await fetch('/api/listclassify?kind=' + encodeURIComponent(box.dataset.kind || ''), {
        method: 'POST', headers: {'Content-Type': 'text/plain; charset=utf-8'}, body: t.value
      }).catch(() => null);
      if (mine !== serial || !r || !r.ok) return;
      const rows = await r.json().catch(() => null);
      if (mine === serial && rows) draw(rows);
    };
    t.addEventListener('input', () => {
      reconcileRoutes();
      stripeRows();
      serial++;
      clearTimeout(timer);
      timer = setTimeout(classify, 120);
    });
    if (routeValues && routeSide) routeValues.addEventListener('input', () => {
      routes = routeValues.value.split('\n');
      for (const [i, line] of Array.from(routeSide.children).entries()) {
        const select = line.firstElementChild;
        if (select) select.value = routes[i] || defaultRoute;
      }
    });
    t.addEventListener('scroll', () => { side.scrollTop = t.scrollTop; if (routeSide) routeSide.scrollTop = t.scrollTop; });
    stripeRows();
    classify();
  }
}

// A page fetched is laid out once, unseen, and kept so: the first time it
// is shown costs a frame, as every other time does. So is one whose part
// was drawn anew while away.
function warm(sec) {
  if (!sec.classList.contains('away') || sec.classList.contains('warm')) return;
  sec.classList.add('warm');
  afterPaint(() => sec.classList.remove('warm'));
}
const warming = new WeakMap();
function warmSoon(sec) {
  clearTimeout(warming.get(sec));
  warming.set(sec, setTimeout(() => warm(sec), 100));
}

// show: one page in place of the one shown
function show(sec) {
  const was = current;
  current = sec;
  const name = sec.dataset.page;
  sec.classList.remove('away', 'warm');
  if (was && was !== sec) {
    was.classList.add('away');
    // a plain form's result is said once, on the page it came back to
    for (const f of was.querySelectorAll('.pgflash')) f.remove();
    // edits not saved go with the page: back on it, what is applied
    for (const p of was.querySelectorAll('[data-fresh]')) revert(p);
    was.dispatchEvent(new Event('pg:hide'));
  }
  document.body.dataset.page = name;
  for (const a of document.querySelectorAll('#navitems a')) a.classList.toggle('on', a.getAttribute('href') === '/' + name);
  // the frame's parts are drawn for the page shown: its menu item lit
  for (const id of ['header', 'navitems', 'svcbox']) {
    const el = document.getElementById(id);
    if (!el || !el.dataset.poll) continue;
    el.dataset.poll = el.dataset.poll.replace(/^\/frag\/[^/]+\//, '/frag/' + name + '/');
    ticket(el); // an answer on its way is of the page before
  }
  following(sec);
  sec.dispatchEvent(new Event('pg:show'));
  afterPaint(() => { if (current === sec) freshen(sec); });
}

// freshen: what a page or a tab just shown says, brought up to date. A
// part refreshing by itself is asked when its period is over -- it waited
// while away; one refreshed by actions, and one marked data-fresh, always,
// unless the user has edits in it not saved.
function freshen(root) {
  const now = Date.now();
  const sel = '[data-poll],[data-sync],[data-fresh]';
  for (const el of [root, ...root.querySelectorAll(sel)]) {
    if (!el.matches(sel) || away(el)) continue;
    if (el.dataset.poll) {
      if ((due.get(el) || 0) > now) continue;
      due.set(el, now + period(el));
    } else if (el.dataset.fresh && dirty(el)) continue;
    poll(el);
  }
}

function refreshRoutingLists() {
  const sec = sections.get('lists');
  if (!sec) return;
  for (const el of sec.querySelectorAll('[data-fresh]')) if (!dirty(el)) poll(el);
}

// The route pickers are drawn from the form's routes textarea. Compare and
// restore that field, which holds the saved defaults and the current edits.
const editableFields = 'textarea, input, select:not(.entry-routes select)';

// dirty: whether a part has a field changed and not saved
function dirty(el) {
  for (const f of el.querySelectorAll(editableFields)) {
    if (f.type === 'checkbox' || f.type === 'radio') {
      if (f.checked !== f.defaultChecked) return true;
    } else if (f.tagName === 'SELECT') {
      // With no option marked selected, a single-select shows its first option.
      const marked = [...f.options].some(o => o.defaultSelected);
      for (const [i, o] of [...f.options].entries()) {
        if (o.selected !== (marked ? o.defaultSelected : i === 0 && !f.multiple)) return true;
      }
    } else if (f.type !== 'hidden' && f.type !== 'file' && f.value !== f.defaultValue) return true;
  }
  return false;
}

// revert: a part's edits not saved undone -- its fields as they were drawn,
// what is applied. A list edited and left kept the edit on the page's
// return, not applied, and looked as if it were.
function revert(el) {
  if (!dirty(el)) return false;
  for (const f of el.querySelectorAll(editableFields)) {
    let was = false;
    if (f.type === 'checkbox' || f.type === 'radio') {
      was = f.checked !== f.defaultChecked;
      f.checked = f.defaultChecked;
    } else if (f.tagName === 'SELECT') {
      const marked = [...f.options].some(o => o.defaultSelected);
      for (const [i, o] of [...f.options].entries()) {
        const want = marked ? o.defaultSelected : i === 0 && !f.multiple;
        was = was || o.selected !== want;
        o.selected = want;
      }
    } else if (f.type !== 'hidden' && f.type !== 'file') {
      was = f.value !== f.defaultValue;
      f.value = f.defaultValue;
    }
    if (was) f.dispatchEvent(new Event('input', {bubbles: true}));
  }
  return true;
}

// Esc in a part redrawn on its page's return undoes its edits, and draws
// it as it stands now
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || e.defaultPrevented) return;
  const p = e.target.closest && e.target.closest('[data-fresh]');
  if (!p || !revert(p)) return;
  e.preventDefault();
  poll(p);
});

// setURL: the address bar follows what is shown; push for a new step back
function setURL(u, push) {
  const to = u.pathname + u.search + u.hash;
  if (to !== location.pathname + location.search + location.hash) {
    if (push) history.pushState({page: pageOf(u)}, '', to);
    else history.replaceState(Object.assign({}, history.state), '', to);
  }
  const sec = sections.get(pageOf(u));
  if (sec) sec.dataset.url = u.pathname + u.search;
}

// go: show the page of url, and its tab. A link of the menu, with no tab
// of its own, shows the page as it was left.
let navs = 0;
async function go(url, push) {
  const u = new URL(url, location.href);
  const name = pageOf(u);
  if (!name) { location.href = u.href; return; }
  const n = ++navs;
  let sec = sections.get(name);
  if (!sec) {
    try { sec = await load(name); } catch (e) { location.href = u.href; return; }
    if (n !== navs) return; // another was asked for meanwhile
  }
  // a step back shows its address as it is: no tab in it is the first
  if (push && !u.search && sec.dataset.url) u.search = new URL(sec.dataset.url, location.href).search;
  if (sec !== current) show(sec);
  for (const t of sec.querySelectorAll('[data-tabs]')) {
    const first = t.querySelector('[data-tab]');
    const v = u.searchParams.get(t.dataset.tabs) || (!push && first && first.dataset.tab);
    if (v) tab(sec, t.dataset.tabs, v);
  }
  setURL(u, push);
  // what else of the address is the page's own: the verdicts' network
  sec.dispatchEvent(new CustomEvent('pg:url', {detail: u}));
  if (u.hash) point(u.hash.slice(1));
}
addEventListener('popstate', () => go(location.href, false));

// A page's own tabs -- the verdicts', the logs' -- each with a part of its
// own, kept: [data-tabs=param] holds the links (data-tab), [data-panels=
// param] the parts, one shown. The address says the tab as param.
function tab(sec, param, value, byUser) {
  const bar = sec.querySelector('[data-tabs="' + param + '"]');
  const stack = sec.querySelector('[data-panels="' + param + '"]');
  const panel = stack && [...stack.children].find(p => p.dataset.tab === value);
  if (!bar || !panel || !panel.classList.contains('away')) return;
  for (const a of bar.querySelectorAll('[data-tab]')) a.classList.toggle('on', a.dataset.tab === value);
  for (const p of stack.children) p.classList.toggle('away', p !== panel);
  // the bar's own refresh draws its counts with this tab lit
  if (bar.dataset.poll) {
    bar.dataset.poll = withParam(bar.dataset.poll, param, value);
    ticket(bar);
  }
  following(panel);
  stack.dispatchEvent(new Event('tab:show'));
  if (byUser) {
    const loc = new URL(location.href);
    loc.searchParams.set(param, value);
    setURL(loc, true);
  }
  afterPaint(() => { if (!away(panel)) freshen(panel); });
}

function withParam(url, name, value) {
  const u = new URL(url, location.href);
  if (value === '' || value == null) u.searchParams.delete(name);
  else u.searchParams.set(name, value);
  return u.pathname + u.search;
}

// A link to a page shows it at once. The menu and the tabs take the press,
// not the click: a click waits for the button to come back up, a quarter
// of a second after it went down. The click that follows finds the page
// already shown, and does nothing more.
function pageLink(e) {
  if (e.button !== 0 || e.ctrlKey || e.shiftKey || e.metaKey || e.altKey) return null;
  const a = e.target.closest('a[href]');
  if (!a || a.target || a.hasAttribute('download')) return null;
  const u = new URL(a.href, location.href);
  return pageOf(u) ? {a, u} : null;
}
function follow(a, u) {
  const bar = a.closest('[data-tabs]');
  if (bar && a.dataset.tab && current && current.contains(bar)) {
    tab(current, bar.dataset.tabs, a.dataset.tab, true);
    return;
  }
  go(u, true);
}
document.addEventListener('pointerdown', e => {
  if (e.pointerType !== 'mouse') return;
  const l = pageLink(e);
  if (l && l.a.closest('#navitems, [data-tabs]')) follow(l.a, l.u);
});
document.addEventListener('click', e => {
  if (e.defaultPrevented) return;
  const l = pageLink(e);
  if (!l) return;
  e.preventDefault();
  follow(l.a, l.u);
});

// the language switch comes back to the page shown, with its tab
document.addEventListener('click', e => {
  const a = e.target.closest('#langs a');
  if (!a) return;
  const u = new URL(a.href, location.href);
  u.searchParams.set('back', location.pathname + location.search);
  a.href = u.pathname + u.search;
}, true);

// changed: the control an instant form sent. The answer redraws the whole
// form, and a field being typed into meanwhile -- another one -- would
// get the saved value back and lose what was typed; it keeps its text,
// focus and caret. The control sent takes the server's value: a refused
// change shows as refused.
async function send(url, body, target, changed, presetOp) {
  const el = byId(target);
  if (!el) return;
  const current = ticket(el);
  try {
    const r = await fetch(url, {method: 'POST', body});
    // an HTTP error is not a part of the page: a refused key, a server
    // error page would have replaced the form
    if (!r.ok) {
      if (current()) failed(el, 'HTTP ' + r.status + ' ' + r.statusText);
      return;
    }
    const html = await r.text();
    if (!current()) return;
    const a = document.activeElement;
    const keep = changed !== undefined && a && el.contains(a) && a.name && a.name !== changed &&
      'value' in a ? {name: a.name, value: a.value, s: a.selectionStart, e: a.selectionEnd} : null;
    finishPreset(presetOp);
    replacePart(el, html);
    reblink(el);
    regroup(el);
    el._html = undefined;
    // an answer may carry a new value for a field outside it: the DNS test
    // puts the address that answered in place of the one written
    for (const f of el.querySelectorAll('[data-fill]')) {
      const t = (el.closest('.pg') || document).querySelector('[name="' + CSS.escape(f.dataset.fill) + '"]');
      if (t) t.value = f.textContent;
      f.remove();
    }
    // a dialog whose save was refused comes back open, on what was typed
    for (const d of el.querySelectorAll('dialog[data-show]')) d.showModal();
    // an action may change what other parts show: the mode is in the header
    // and in the settings, and one changed in either left the other showing
    // the old one. The rest are drawn afresh now -- the server keeps what
    // they are drawn from in memory, a part costs it a millisecond -- not
    // at the next turn of the timer; those of a page not shown when it is.
    // Those with no period of their own are data-sync.
    const now = Date.now();
    for (const p of document.querySelectorAll('[data-poll],[data-sync]')) {
      if (p === el || p.contains(el) || el.contains(p)) continue;
      if (!p.dataset.poll) poll(p);
      else if (away(p)) due.set(p, 0);
      else { due.set(p, now + period(p)); poll(p); }
    }
    if (keep) {
      const b = el.querySelector('[name="' + CSS.escape(keep.name) + '"]');
      if (b) {
        b.value = keep.value;
        b.focus();
        try { b.setSelectionRange(keep.s, keep.e); } catch (e) { /* not a text field */ }
      }
    }
  } catch (e) {
    if (current()) failed(el, String(e));
  } finally {
    if (finishPreset(presetOp)) paintPresetTree(el);
  }
}

document.addEventListener('submit', e => {
  if (e.defaultPrevented) return;
  const f = e.target;
  if (f.matches('[data-routing-import]') && !f.elements.routing.files.length) {
    e.preventDefault();
    const err = f.querySelector('.transfer-error');
    err.textContent = f.dataset.fileError;
    err.hidden = false;
    return;
  }
  if (f.matches('[data-settings-archive]') && !f.elements.archive.files.length) {
    e.preventDefault();
    const err = f.querySelector('.transfer-error');
    err.textContent = f.dataset.fileError;
    err.hidden = false;
    return;
  }
  const q = (e.submitter && e.submitter.dataset.confirm) || f.dataset.confirm;
  if (q && !f._confirmed) {
    e.preventDefault();
    const submitter = e.submitter;
    // The verdicts header may refresh while the confirmation is open.
    const network = f.elements.namedItem('net');
    const confirmedNetwork = network?.value;
    appDialog(q).then(ok => {
      if (!ok || !f.isConnected) return;
      if (network) network.value = confirmedNetwork;
      f._confirmed = true;
      f.requestSubmit(submitter);
    });
    return;
  }
  f._confirmed = false;
  const b = e.submitter, label = b && b.textContent;
  if (b && b.dataset.busy) {
    // a plain form reloads the page: the button is disabled after the
    // submission has taken its value, or the value is lost
    setTimeout(() => { b.disabled = true; b.textContent = b.dataset.busy; });
  }
  if (!f.dataset.swap) return;
  e.preventDefault();
  const fd = new FormData(f);
  if (b && b.name) fd.append(b.name, b.value);
  // a button may send the form elsewhere, with the answer going elsewhere too
  const url = (b && b.getAttribute('formaction')) || f.action;
  swap(url, new URLSearchParams(fd), (b && b.dataset.target) || f.dataset.swap).then(() => {
    // a button outside the part replaced comes back to itself
    if (b && b.isConnected && b.dataset.busy) { b.disabled = false; b.textContent = label; }
  });
});

document.addEventListener('change', async e => {
  const el = e.target, f = el.form;
  if (!f || !f.dataset.instant || !el.name) return;
  const fd = new URLSearchParams();
  fd.append('field', el.name);
  fd.append('value', el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value);
  for (const h of f.querySelectorAll('input[type=hidden]')) fd.append(h.name, h.value);
  let presetOp;
  if (f.matches('[data-preset-tree]')) {
    const leaves = el.hasAttribute('data-preset-group') ?
      [...el.closest('.preset-group').querySelectorAll('[data-preset-leaf]')] : [el];
    presetOp = {ids: leaves.map(c => c.name), on: el.checked};
    presetOps.push(presetOp);
    paintPresetTree(f);
  }
  swap(f.action, fd, f.dataset.swap, el.name, presetOp);
});

document.addEventListener('click', e => {
  const o = e.target.closest('[data-open]');
  if (o) byId(o.dataset.open).showModal();
  const c = e.target.closest('[data-close]');
  if (c) c.closest('dialog').close();
});

// A dialog left unsent -- Cancel, Esc -- shows what is saved when opened
// again, not what was typed into it and dropped. A refused save's dialog
// was drawn on what was typed: the part it came in is drawn afresh. close
// does not bubble: it is caught on its way down.
document.addEventListener('close', e => {
  const d = e.target;
  if (!(d instanceof HTMLDialogElement)) return;
  const f = d.querySelector('form[data-reset]');
  if (f) f.reset();
  const part = d.dataset.refresh && d.parentElement && d.parentElement.closest('[id]');
  if (part) refresh(part, d.dataset.refresh);
}, true);

async function refresh(el, url) {
  const current = ticket(el);
  const r = await fetch(url).catch(() => null);
  if (!r || !r.ok) return;
  const html = await r.text();
  if (current()) {
    replacePart(el, html);
    reblink(el);
    regroup(el);
    el._html = undefined;
  }
}

// A .conf form has a text field and a file picker, and the server takes
// the file first. What the field shows must be what is sent: a file picked
// is shown in the field, and a file dropped on the field, or the field
// edited, drops the file picked before -- it used to be sent instead of
// the text on screen.
// A file is read in the background: only the last one picked or dropped
// fills the field, and none does once the field is edited by hand.
function confFile(f) { return f && f.querySelector('input[type=file]'); }
function readInto(t, file) {
  const current = ticket(t);
  const fr = new FileReader();
  fr.onload = () => { if (current()) t.value = fr.result; };
  fr.readAsText(file);
}
document.addEventListener('dragover', e => { if (e.target.closest('[data-drop]')) e.preventDefault(); });
document.addEventListener('drop', e => {
  const t = e.target.closest('[data-drop]');
  if (!t || !e.dataTransfer.files[0]) return;
  e.preventDefault();
  const p = confFile(t.form);
  if (p) p.value = '';
  readInto(t, e.dataTransfer.files[0]);
});
document.addEventListener('change', async e => {
  const p = e.target;
  if (p.type !== 'file' || !p.form || !p.files[0]) return;
  if (p.dataset.listImport !== undefined) {
    const t = p.form.querySelector('textarea[name="entries"]');
    const file = p.files[0];
    const showError = text => {
      let m = p.form.querySelector('.list-import-error');
      if (!m) {
        m = document.createElement('div');
        m.className = 'msg bad list-import-error';
        p.form.append(m);
      }
      m.textContent = text;
    };
    if (!t) { p.value = ''; return; }
    if (file.size > +(p.dataset.maxBytes || 0)) {
      showError(p.dataset.tooLarge);
      p.value = '';
      return;
    }
    if (dirty(p.form) && !await appDialog(p.dataset.replace)) { p.value = ''; return; }
    const current = ticket(t);
    const fr = new FileReader();
    fr.onload = () => {
      if (!current()) return;
      const m = p.form.querySelector('.list-import-error');
      if (m) m.remove();
      t.value = fr.result;
      t.dispatchEvent(new Event('input', {bubbles: true}));
      t.focus();
      t.setSelectionRange(0, 0);
    };
    fr.onerror = () => { if (current()) showError(p.dataset.readError); };
    fr.readAsText(file);
    p.value = '';
    return;
  }
  const t = p.form.querySelector('[data-drop]');
  if (t) readInto(t, p.files[0]);
});
document.addEventListener('input', e => {
  const t = e.target.closest('[data-drop]');
  if (!t) return;
  ticket(t);
  const p = confFile(t.form);
  if (p) p.value = '';
});

// --- polling ---
const due = new Map();
// a refresh still under way: the timer does not start another beside it.
// Each refresh clears its own mark whatever happened: one outrun by an
// action's answer used to leave the mark behind, and the part never
// refreshed again.
const busy = new WeakMap();
// Nor is text selected in a part, to be copied: a log line selected was
// gone within three seconds.
function selectedIn(el) {
  const s = getSelection();
  return s && !s.isCollapsed && (el.contains(s.anchorNode) || el.contains(s.focusNode));
}
async function poll(el) {
  // a field being edited is not replaced under the user's hands. A field
  // only: a menu item or a button keeps the focus once clicked -- the pages
  // are one document -- and the menu's counts stopped there for good, "0 · 0"
  // from a reset while the verdicts page under them was full again.
  const a = document.activeElement;
  if (a !== el && el.contains(a) && a.matches('input, textarea, select, [contenteditable]')) return;
  if (selectedIn(el)) return;
  // a newer request -- the filter's, an action's -- wins over this one
  const current = ticket(el);
  const mark = {};
  busy.set(el, mark);
  try {
    const url = el.dataset.poll || el.dataset.sync || el.dataset.fresh;
    const r = await fetch(url, {signal: AbortSignal.timeout(15000)}).catch(() => null);
    if (!r || !r.ok) return;
    const html = await r.text();
    if (!current() || selectedIn(el) || (el.dataset.fresh && dirty(el))) return;
    // the same as drawn: nothing to lay out again -- the verdicts' table
    // came every ten seconds, and took a tenth of a second each time
    if (html === el._html) return;
    const top = el.scrollTop;
    const bottom = top + el.clientHeight >= el.scrollHeight - 4;
    const follow = el.dataset.follow !== undefined && follows(el, bottom);
    const at = el.dataset.follow !== undefined && !follow ? readingAt(el) : null;
    replacePart(el, html);
    reblink(el);
    regroup(el);
    el._html = html;
    if (follow) el.scrollTop = el.scrollHeight;
    else if (!at || !backTo(el, at)) el.scrollTop = top;
    const sec = el.closest('.pg');
    if (sec && sec.classList.contains('away')) warmSoon(sec);
  } catch (e) {
    // the body cut off by the timeout: the next period tries again
  } finally {
    if (busy.get(el) === mark) busy.delete(el);
  }
}
// Where a reader is in a part of lines, one to a row: the line at the top
// of the view, and how far into it. A log's last 400 lines are a window
// that slides, and with "follow" off the text being read went up out of
// view as lines were added -- 30 lines in three seconds, 30 lines up. It is
// found again by its text, at or above where it was.
function readingAt(el) {
  const cs = getComputedStyle(el);
  const lh = parseFloat(cs.lineHeight), pad = parseFloat(cs.paddingTop) || 0;
  if (!(lh > 0)) return null;
  const pos = Math.max(el.scrollTop - pad, 0);
  const i = Math.floor(pos / lh);
  const lines = el.textContent.split('\n');
  return i < lines.length ? {i, text: lines[i], off: el.scrollTop - pad - i * lh, lh, pad} : null;
}
function backTo(el, at) {
  const lines = el.textContent.split('\n');
  for (let j = Math.min(at.i, lines.length - 1); j >= 0; j--) {
    if (lines[j] === at.text) {
      el.scrollTop = at.pad + j * at.lh + at.off;
      return true;
    }
  }
  return false;
}

setInterval(() => {
  const now = Date.now();
  for (const el of document.querySelectorAll('[data-poll]')) {
    // a page or a tab not shown waits: it is drawn afresh when shown
    if (away(el)) continue;
    // the page came rendered: the first refresh is one period away
    if (!due.has(el)) { due.set(el, now + period(el)); continue; }
    if (due.get(el) <= now && !busy.has(el)) { due.set(el, now + period(el)); poll(el); }
  }
}, 500);

// The verdict filter refreshes its table as it is typed into: the parts
// it names, or the self-refreshing parts in them -- each tab's table; those
// not shown when they are.
let filterTimer;
document.addEventListener('input', e => {
  const q = e.target.closest('[data-filter]');
  if (!q) return;
  clearTimeout(filterTimer);
  filterTimer = setTimeout(() => {
    for (const id of q.dataset.filter.split(' ')) {
      const t = byId(id);
      if (!t) continue;
      for (const el of t.matches('[data-poll]') ? [t] : t.querySelectorAll('[data-poll]')) {
        el.dataset.poll = withParam(el.dataset.poll, 'q', q.value);
        if (away(el)) due.set(el, 0); else poll(el);
      }
    }
    const loc = new URL(location.href);
    loc.searchParams.set('q', q.value);
    setURL(loc, false);
  }, 200);
});

// A part with data-follow shows its newest lines, at the bottom: on the log
// page as its "follow" switch says, kept per browser -- a viewing
// preference; elsewhere while it is scrolled to the bottom. With no switch
// it never followed: the overview's events showed their oldest lines, the
// newest hidden below. The switch is the page's own: the overview's events
// followed the log page's once both were in the document.
function followSwitch(el) {
  const sec = el.closest('.pg');
  return sec && sec.querySelector('#follow');
}
function follows(el, atBottom) {
  const c = followSwitch(el);
  return c ? c.checked : atBottom;
}
// a part following its switch, shown: at its end, before it is drawn
function following(root) {
  for (const el of [root, ...root.querySelectorAll('[data-follow]')]) {
    if (el.matches('[data-follow]') && !away(el) && followSwitch(el) && follows(el)) el.scrollTop = el.scrollHeight;
  }
}
document.addEventListener('change', e => {
  if (e.target.id !== 'follow') return;
  try { localStorage.setItem('follow', e.target.checked ? '1' : '0'); } catch (err) {}
});
function followPref(sec) {
  const c = sec.querySelector('#follow');
  if (c) {
    try { c.checked = localStorage.getItem('follow') !== '0'; } catch (e) {}
  }
}

// The page scrolls in its section, not the window, and "back" restores only
// the window's scroll: a page left from its middle came back at the top,
// save when the browser kept it whole. Where the section stood is kept in
// the page's history entry and put back when the entry is returned to.
function keepScroll() {
  if (!current) return;
  try { history.replaceState(Object.assign({}, history.state, {top: current.scrollTop}), ''); } catch (e) {}
}
(function () {
  if (!main) return;
  let t;
  main.addEventListener('scroll', () => { clearTimeout(t); t = setTimeout(keepScroll, 150); }, true);
  addEventListener('pagehide', keepScroll);
})();

// what blinks: a checkbox is too small to be seen blinking, its label goes
// with it
function blinkTarget(id) {
  const el = byId(id);
  if (el && el.matches('input[type=checkbox], input[type=radio]') && el.closest('label')) return el.closest('label');
  return el;
}
function blinkOn(el, elapsed) {
  el.classList.remove('blink');
  void el.offsetWidth; // restarts the animation on a second click
  // carried on where it was, in an element drawn anew
  el.style.animationDelay = elapsed ? -elapsed + 'ms' : '';
  el.classList.add('blink');
  el.addEventListener('animationend', () => { el.classList.remove('blink'); el.style.animationDelay = ''; }, {once: true});
}
// --- the settings' groups ---
// A group opens and closes on its title, all closed when the window opens.
// The form is drawn anew after every change and every look at the service:
// the groups open then are opened again, for as long as the window lives.
const openGroups = new Set();

// Only presentation lives here. Go validates and applies each group in one
// settings write. Keep later presses visible while earlier replies arrive.
const presetOps = [];
function finishPreset(op) {
  const i = presetOps.indexOf(op);
  if (i < 0) return false;
  presetOps.splice(i, 1);
  return true;
}
function paintPresetTree(root) {
  for (const g of root.querySelectorAll('.preset-group')) {
    const leaves = [...g.querySelectorAll('[data-preset-leaf]')];
    for (const c of leaves) {
      c.checked = c.defaultChecked;
      for (const op of presetOps) if (op.ids.includes(c.name)) c.checked = op.on;
    }
    const count = leaves.filter(c => c.checked).length;
    const parent = g.querySelector('[data-preset-group]');
    parent.checked = leaves.length > 0 && count === leaves.length;
    parent.indeterminate = count > 0 && count < leaves.length;
    parent.setAttribute('aria-checked', parent.indeterminate ? 'mixed' : String(parent.checked));
    g.querySelector('[data-preset-count]').textContent = count + ' / ' + leaves.length;
  }
}

let pressedPreset = null;
document.addEventListener('pointerdown', e => {
  pressedPreset = null;
  if (e.button !== 0 || e.pointerType !== 'mouse') return;
  const label = e.target.closest('[data-preset-tree] label');
  const c = label && label.querySelector('input[type=checkbox]');
  if (!c) return;
  e.preventDefault();
  pressedPreset = c.name;
  c.checked = c.indeterminate || !c.checked;
  c.indeterminate = false;
  c.dispatchEvent(new Event('change', {bubbles: true}));
});
document.addEventListener('click', e => {
  if (!e.detail || !pressedPreset) return;
  const label = e.target.closest('[data-preset-tree] label');
  const c = label && label.querySelector('input[type=checkbox]');
  if (c && c.name === pressedPreset) e.preventDefault();
  pressedPreset = null;
}, true);
document.addEventListener('toggle', e => {
  const d = e.target;
  if (!(d instanceof HTMLDetailsElement) || !d.dataset.grp) return;
  if (d.open) openGroups.add(d.dataset.grp); else openGroups.delete(d.dataset.grp);
}, true);
// A group's title answers the press, not the release, as the menu and the
// tabs do: on click it lagged by the time the button was held. The click
// that follows is the browser's own toggle, it would undo ours; the keys
// (Enter, Space) still toggle through it.
let pressed = null;
document.addEventListener('pointerdown', e => {
  pressed = null;
  if (e.pointerType !== 'mouse' || e.button !== 0) return;
  const s = e.target.closest('details[data-grp] > summary');
  if (!s) return;
  if (e.target.closest('label,input,button,select,a')) return;
  e.preventDefault(); // no focus ring, no text selected on a double press
  s.parentElement.open = !s.parentElement.open;
  pressed = s;
});
document.addEventListener('click', e => {
  if (pressed && e.detail && e.target.closest('summary') === pressed) e.preventDefault();
  pressed = null;
}, true);
function regroup(root) {
  for (const d of root.querySelectorAll('details[data-grp]')) d.open = openGroups.has(d.dataset.grp);
  paintPresetTree(root);
}

// The part pointed at blinks on when the part around it is drawn anew: a
// page shown has its parts refreshed right after (see freshen), and the
// settings' fields, the DNS boxes and the second tunnel's switch were
// replaced by new ones a frame into their blink -- it was not seen at all.
let blinking = null;
const BLINK_MS = 1800; // .blink in ui.css: 0.6 s three times
function reblink(root) {
  if (!blinking) return;
  const elapsed = performance.now() - blinking.at;
  if (elapsed >= BLINK_MS) { blinking = null; return; }
  const el = blinkTarget(blinking.id);
  if (el && root.contains(el) && !el.classList.contains('blink')) blinkOn(el, elapsed);
}

// A help link points at a part of a page (/settings#attempts): it is shown
// and its edge blinks, to say where to look. Not again on "back".
function point(id) {
  id = id && decodeURIComponent(id);
  const el = id && blinkTarget(id);
  if (!el) return;
  // a row of a group the settings keep closed: its group opens
  const g = el.closest('details[data-grp]');
  if (g && !g.open) g.open = true;
  el.scrollIntoView({block: 'center'});
  blinking = {id, at: performance.now()};
  blinkOn(el, 0);
  // the browser focuses the anchor's target when it can (the log, a field, a
  // checkbox), and its focus ring stayed after the blink: the blink says where
  // to look, not the ring, as on every other link
  const t = byId(id);
  const unfocus = () => { const a = document.activeElement; if (a && a !== document.body && (a === t || el.contains(a))) a.blur(); };
  unfocus();
  requestAnimationFrame(unfocus);
}

// The start: the page that came with the document is set going, and the
// others are fetched once it is drawn, one after another.
document.addEventListener('DOMContentLoaded', () => {
  if (!current) return;
  regroup(current);
  current.dataset.url = location.pathname + location.search;
  followPref(current);
  init(current);
  history.replaceState(Object.assign({}, history.state, {page: current.dataset.page}), '');
  const nav = performance.getEntriesByType('navigation')[0];
  const st = history.state;
  if (nav && nav.type !== 'navigate' && typeof st.top === 'number') current.scrollTop = st.top;
  // after the browser's own jump to the anchor, which would undo the centring
  if (!nav || nav.type !== 'back_forward') addEventListener('load', () => point(location.hash.slice(1)));
  afterPaint(async () => {
    for (const name of pageNames) {
      if (sections.has(name)) continue;
      try {
        followPref(await load(name));
      } catch (e) {
        // fetched when asked for
      }
      await new Promise(r => setTimeout(r, 0));
    }
  });
});
addEventListener('hashchange', () => point(location.hash.slice(1)));

// The tunnels' state -- the header's chips, the overview's and the second
// tunnel's -- follows the tunnels every second: the parts they are in are
// drawn every five or ten, and the chips said green while a part below
// still said the tunnel was down (see tunnelpulse.go). Not while hidden.
// The network comes with it: another one has every part drawn anew at once.
let netSeen = '';
let tunnelsBusy = false;
setInterval(async () => {
  if (tunnelsBusy || document.hidden || !document.querySelector('[data-tunnel]')) return;
  tunnelsBusy = true;
  try {
    const r = await fetch('/api/tunnels', {signal: AbortSignal.timeout(15000)}).catch(() => null);
    if (!r || !r.ok) return;
    const st = await r.json().catch(() => null);
    if (!st) return;
    const chip = document.getElementById('netchip');
    if (st.net && st.net !== netSeen) {
      const was = netSeen || (chip && chip.dataset.cur);
      netSeen = st.net;
      if (was && was !== st.net) {
        for (const p of document.querySelectorAll('[data-poll],[data-sync],[data-fresh]')) {
          if (p.dataset.poll) due.set(p, 0); else if (!away(p)) poll(p);
        }
      }
    }
    // A tunnel omitted because its live sample expired keeps its last
    // result until the next sample; an absent chip is never recreated.
    tunnelSnapshot = {...tunnelSnapshot, ...st};
    paintTunnels();
  } finally {
    tunnelsBusy = false;
  }
}, 1000);
