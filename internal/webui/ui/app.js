'use strict';

// The window of AnyVPN Kill Switch. Everything it shows comes from the program
// once a second; every button sends one command.

const $ = (selector) => document.querySelector(selector);
const colors = ['gray', 'green', 'yellow', 'red'];
const icons = ['icon-off.png', 'icon-on.png', 'icon-paused.png', 'icon-blocked.png'];

let token = sessionStorage.getItem('token') || '';
let state = null;
let countries = new Map();
let selected = new Set();
let lastPicked = -1;
let busy = false;
let drawn = {};
let toastTimer = 0;

function lock(text) {
  token = '';
  sessionStorage.removeItem('token');
  $('#app').hidden = true;
  $('#locked').hidden = false;
  if (text) $('#locked-text').textContent = text;
}

async function api(path, body) {
  const options = { headers: { Authorization: 'Bearer ' + token } };
  if (body) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 401) {
    lock('The program was restarted since this page was opened.');
    throw new Error('locked');
  }
  if (!response.ok) throw new Error((await response.text()).trim());
  return response.json();
}

const send = (cmd, arg) => api('/api/command', { cmd, arg: arg || '' });

function toast(text) {
  const box = $('#toast');
  box.textContent = text.trim();
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, Math.min(12000, 3000 + text.length * 40));
}

// ask shows a question and resolves to true for the confirming button.
function ask(text, yes = 'OK', no = 'Cancel') {
  const dialog = $('#dialog');
  $('#dialog-text').textContent = text;
  $('#dialog-yes').textContent = yes;
  $('#dialog-no').textContent = no || '';
  $('#dialog-no').hidden = !no;
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'yes'), { once: true });
  });
}

const tell = (text) => ask(text, 'OK', null);

// act runs one user action at a time and shows what went wrong.
async function act(work) {
  if (busy) return;
  busy = true;
  document.body.style.cursor = 'progress';
  try {
    await work();
  } catch (error) {
    if (error.message !== 'locked') await tell(error.message || 'The program does not answer.');
  } finally {
    busy = false;
    document.body.style.cursor = '';
    refresh();
  }
}

// run sends a command; its refusal becomes an error.
async function run(cmd, arg) {
  const r = await send(cmd, arg);
  if (!r.ok) throw new Error(r.text);
  return r;
}

function changed(name, value) {
  const text = JSON.stringify(value);
  if (drawn[name] === text) return false;
  drawn[name] = text;
  return true;
}

// What to do when the system does not show the messages, which only the person at
// the computer can do.
const messageHelp = {
  macOS: 'Messages are shown by macOS as coming from “Script Editor”. If the test message does not appear, open System Settings → Notifications → Script Editor and allow notifications (if it is not listed, press the button first), and turn Focus off.',
  Linux: 'Messages are sent with notify-send (package libnotify-bin, or libnotify). If the test message does not appear, install it and check that your desktop shows notifications.',
};

function drawMessages(system) {
  const help = messageHelp[system] || '';
  document.querySelector('.notify').hidden = !help;
  $('#notify-note').hidden = !help;
  $('#notify-note').textContent = help;
  $('#notify-settings').hidden = system !== 'macOS';
}

// Location services find the computer from the Wi-Fi networks around it, whatever
// address a VPN gives; shown only while the system says they are on.
const locationHelp = {
  macOS: 'Location Services of macOS are on. macOS, and the apps it allows, can tell where this Mac is from the Wi-Fi networks around it, also while a VPN hides your address. Turn them off in System Settings → Privacy & Security → Location Services if you do not need them.',
  Linux: 'The location services of your desktop are on. Programs it allows can tell where this computer is from the Wi-Fi networks around it, also while a VPN hides your address. Turn them off in the privacy settings of your desktop if you do not need them.',
};

function drawLocation(location, system) {
  const on = location === 'on';
  $('#location').hidden = !on;
  $('#location').title = locationHelp[system] || '';
  $('#location-settings').hidden = system !== 'macOS';
}

function fillList(id, items, label, remove) {
  if (!changed(id, items)) return;
  const list = $(id);
  list.replaceChildren(...items.map((item) => {
    const li = document.createElement('li');
    const span = document.createElement('span');
    span.textContent = label(item);
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Remove';
    button.setAttribute('aria-label', 'Remove ' + label(item));
    button.addEventListener('click', () => act(() => remove(item)));
    li.append(span, button);
    return li;
  }));
}

function drawRows(rows) {
  const keys = new Set(rows.map((r) => r.key));
  selected = new Set([...selected].filter((k) => keys.has(k)));
  if (!changed('rows', [rows, [...selected]])) return;
  $('#rows').replaceChildren(...rows.map((row, index) => {
    const tr = document.createElement('tr');
    tr.className = selected.has(row.key) ? 'selected' : '';
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = selected.has(row.key);
    box.setAttribute('aria-label', 'Select ' + row.key);
    const first = document.createElement('td');
    first.className = 'pick';
    first.append(box);
    tr.append(first);
    for (const name of ['key', 'country', 'provider', 'status', 'last']) {
      const td = document.createElement('td');
      td.className = name;
      td.textContent = row[name];
      tr.append(td);
    }
    tr.addEventListener('click', (event) => pick(rows, index, event));
    return tr;
  }));
  $('#no-rows').hidden = rows.length > 0;
  $('#pick-all').checked = rows.length > 0 && selected.size === rows.length;
  for (const button of document.querySelectorAll('[data-rows]')) button.disabled = selected.size === 0;
}

function pick(rows, index, event) {
  const on = !selected.has(rows[index].key);
  const from = event.shiftKey && lastPicked >= 0 && lastPicked < rows.length ? lastPicked : index;
  for (let i = Math.min(from, index); i <= Math.max(from, index); i++) {
    if (on) selected.add(rows[i].key); else selected.delete(rows[i].key);
  }
  lastPicked = index;
  selectionChanged();
}

function selectionChanged() {
  drawRows(state.rows);
  suggest();
}

async function suggest() {
  const keys = [...selected];
  if (!keys.length) {
    $('#range-hint').textContent = '';
    return;
  }
  const r = await send('range-suggest', $('#range-size').value + ' ' + keys.join(' '));
  if (r.ok) {
    $('#range').value = r.text || '';
    $('#range-hint').textContent = r.hint ? r.hint + ' Press “Always allow this range” to accept it.' : '';
  } else {
    $('#range-hint').textContent = r.text;
  }
}

function countryName(code) {
  return (countries.get(code) || code) + ' (' + code + ')';
}

function draw(s) {
  state = s;
  $('#header').className = colors[s.color];
  $('#headline').textContent = s.headline;
  $('#detail').textContent = s.detail;
  if (changed('color', s.color)) {
    $('#header-icon').src = icons[s.color];
    $('#favicon').href = icons[s.color];
  }
  document.title = s.headline + ' — AnyVPN Kill Switch';
  $('#warning').textContent = s.warning;
  $('#warning').hidden = !s.warning;

  $('#power').textContent = s.standby ? 'Turn protection on' : 'Turn off';
  $('#approve').disabled = !s.approve;
  for (const id of ['#block', '#check', '#test']) $(id).disabled = s.standby;
  $('#autostart').checked = s.autostart;
  if (changed('lockMode', s.lockMode)) $('#lock-mode').value = s.lockMode;
  $('#lock-note').textContent = s.lock ? s.lock.replace(/^ON:/, 'On:').replace(/^off:/, 'Off:') + '.' : '';
  if (changed('system', s.system)) drawMessages(s.system);
  if (changed('location', [s.location, s.system])) drawLocation(s.location, s.system);

  fillList('#blocked', s.blocked, countryName, (cc) => run('country', 'unblock ' + cc));
  fillList('#always', s.always, countryName, (cc) => run('country', 'unallow ' + cc));
  fillList('#servers', s.servers, (v) => v, (v) => run('vpn-remove', v));
  fillList('#sites', s.sites, (v) => v, (v) => run('site-remove', v));
  const extra = s.found.filter((a) => !s.servers.includes(a));
  $('#found').textContent = extra.length ? 'Also reachable (found automatically): ' + extra.join(', ') : '';
  $('#site-note').textContent = s.sites.length
    ? (s.sitesOpen ? 'Open now. Subdomains are included.' : 'Blocked now. Subdomains are included.')
    : 'Subdomains are included.';
  drawRows(s.rows);

  $('#info').textContent = s.info.join('   |   ');
  $('#version').textContent = 'v' + s.version + ' for ' + s.system;
  const update = $('#update');
  update.textContent = s.update.version ? 'Version ' + s.update.version + ' is available' : 'Check for updates';
}

async function refresh() {
  if (!token) return;
  try {
    const r = await send('ui');
    draw(JSON.parse(r.text));
  } catch (error) {
    if (error.message !== 'locked') {
      $('#header').className = 'gray';
      $('#headline').textContent = 'The program is not running';
      $('#detail').textContent = 'A protected computer stays closed. Waiting for it to answer…';
    }
  }
}

function wire() {
  $('#approve').addEventListener('click', () => act(async () => {
    const r = await run('prepare');
    if (await ask('Current public addresses:\n\n' + r.text + '\nApprove them and reconnect?', 'Approve')) {
      toast((await run('approve', String(r.id))).text);
    }
  }));
  $('#block').addEventListener('click', () => act(async () => toast((await run('block')).text)));
  $('#check').addEventListener('click', () => act(async () => {
    toast('Checking the address…');
    await run('check');
    toast('Checked.');
  }));
  $('#test').addEventListener('click', () => act(async () => {
    toast('Testing: the Internet closes for a few seconds…');
    await tell((await run('test')).text);
  }));
  $('#power').addEventListener('click', () => act(async () => {
    if (state.standby) {
      toast((await run('start')).text);
    } else if (await ask('Turn protection off?\n\nFrom then on nothing stops the Internet when your address changes.\nProtected sites stay blocked until protection is on again.', 'Turn off')) {
      toast((await run('stop')).text);
    }
  }));
  $('#notify-test').addEventListener('click', () => act(async () => {
    toast((await run('notify')).text);
  }));
  $('#autostart').addEventListener('change', (e) => act(() => run('autostart', e.target.checked ? 'on' : 'off')));
  $('#lock-mode').addEventListener('change', (e) => act(async () => {
    try {
      toast((await run('adapter', e.target.value)).text);
    } finally {
      delete drawn.lockMode; // show what the program has, also if it refused
    }
  }));

  for (const [id, verb] of [['#add-blocked', 'block'], ['#add-always', 'allow']]) {
    $(id).addEventListener('submit', (event) => {
      event.preventDefault();
      const code = event.target.querySelector('select').value;
      if (code) act(() => run('country', verb + ' ' + code));
    });
  }
  for (const [id, cmd] of [['#add-server', 'vpn-add'], ['#add-site', 'site-add']]) {
    $(id).addEventListener('submit', (event) => {
      event.preventDefault();
      const input = event.target.querySelector('input');
      const value = input.value.trim();
      if (!value) return;
      act(async () => {
        const r = await run(cmd, value);
        input.value = '';
        const note = r.text.split('\n').find((line) => line.includes('already covered'));
        toast(note || (cmd === 'site-add' ? 'Site added.' : 'Server added.'));
      });
    });
  }

  for (const button of document.querySelectorAll('[data-rows]')) {
    button.addEventListener('click', () => act(async () => {
      const verb = button.dataset.rows;
      const keys = [...selected];
      if (verb === 'remove' && !(await ask('Remove ' + keys.length + ' address(es)? An address in use stops being accepted.', 'Remove'))) return;
      for (const key of keys) await run('history', verb + ' ' + key);
      selected.clear();
    }));
  }
  $('#pick-all').addEventListener('change', (e) => {
    selected = new Set(e.target.checked ? state.rows.map((r) => r.key) : []);
    selectionChanged();
  });
  $('#range-size').addEventListener('change', suggest);
  $('#add-range').addEventListener('submit', (event) => {
    event.preventDefault();
    const value = $('#range').value.trim();
    if (!value) return;
    act(async () => {
      await run('range', 'trust ' + value.split(/[\s,]+/).join(' '));
      $('#range').value = '';
      $('#range-hint').textContent = '';
      selected.clear();
      toast('The range is always allowed now.');
    });
  });

  $('#update').addEventListener('click', (event) => {
    event.preventDefault();
    if (state.update.page) {
      window.open(state.update.page, '_blank', 'noopener,noreferrer');
      return;
    }
    act(async () => tell((await run('update-check')).text));
  });
}

async function start() {
  const code = new URLSearchParams(location.hash.slice(1)).get('code');
  if (code) {
    history.replaceState(null, '', location.pathname); // the code is used once
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    if (response.ok) {
      token = (await response.json()).token;
      sessionStorage.setItem('token', token);
    } else if (!token) {
      lock('That link has been used or has expired.');
      return;
    }
  }
  if (!token) {
    lock();
    return;
  }
  try {
    const list = await api('/api/countries');
    countries = new Map(list.map((c) => [c.code, c.name]));
    for (const select of document.querySelectorAll('#add-blocked select, #add-always select')) {
      select.append(new Option('Choose a country…', ''), ...list.map((c) => new Option(c.name + ' (' + c.code + ')', c.code)));
    }
  } catch (error) {
    return;
  }
  wire();
  $('#locked').hidden = true;
  $('#app').hidden = false;
  await refresh();
  setInterval(() => { if (!busy) refresh(); }, 1000);
}

// a new link opened in this tab only changes the part after "#": load again
window.addEventListener('hashchange', () => { if (location.hash.includes('code=')) location.reload(); });

start();
