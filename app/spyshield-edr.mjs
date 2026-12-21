const path = '/spyshield/security/edr/findings';
const byId = (id) => document.getElementById(id);
const findings = byId('findings');
const status = byId('status');
const refresh = byId('refresh');
const filter = byId('filter');
const states = { open: 'Open', investigating: 'Investigating', resolved: 'Resolved', dismissed: 'Dismissed' };
let rows = [];
let busy = false;
function element(tag, value) {
  const result = document.createElement(tag);
  if (value !== undefined) result.textContent = value;
  return result;
}
function timestamp(value) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return 'Unavailable';
  return new Date(value).toLocaleString();
}
async function request(url, method = 'GET', data) {
  const r = await fetch(url, { method, cache: 'no-store', redirect: 'error', credentials: 'same-origin',
    ...(data ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) } : {}) });
  if (!r.ok) {
    const err = new Error('Shield request failed');
    err.status = r.status;
    throw err;
  }
  return r.json();
}
function controls(available) {
  filter.hidden = !available;
  byId('filterLabel').hidden = !available;
}
function showError(error) {
  if ([401, 403, 404].includes(error.status)) {
    findings.replaceChildren();
    rows = [];
    controls(false);
  }
  byId('signin').hidden = error.status !== 401;
  status.textContent = error.status === 401 ? 'Sign in to review enterprise EDR findings.'
    : error.status === 403 ? 'This view requires the Enterprise EDR add-on and fleet administrator access.'
    : 'Findings could not be loaded. Try Refresh findings.';
}
function render(message = '') {
  findings.replaceChildren();
  const visible = rows.filter((row) => filter.value === 'all' || row.status === filter.value);
  for (const row of visible) {
    const card = element('article');
    const headline = element('h2', row.evidence?.rule_id?.toString().replaceAll('_', ' ') || 'Endpoint detection');
    card.append(headline);
    const evidence = element('dl');
    for (const [key, value] of [
      ['Managed device', row.device_label], ['Severity', row.evidence?.severity], ['Process image', row.evidence?.image],
      ['Process ID', row.evidence?.pid], ['Observed', timestamp(row.evidence?.observed_at)],
      ['Received', timestamp(row.received_at)], ['Review state', states[row.status]]
    ]) {
      const group = element('div');
      group.append(element('dt', key), element('dd', typeof value === 'string' || Number.isFinite(value) ? value : 'Unavailable'));
      evidence.append(group);
    }
    card.append(evidence);
    const form = element('form');
    form.className = 'actions';
    const label = element('label', 'New review state ');
    const next = element('select');
    const choice = element('option', 'Choose a state');
    choice.value = '';
    next.append(choice);
    for (const [key, name] of Object.entries(states)) {
      if (key === row.status) continue;
      const option = element('option', name);
      option.value = key;
      next.append(option);
    }
    next.required = true;
    label.append(next);
    const save = element('button', 'Save review');
    save.type = 'submit';
    form.append(label, save);
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (next.value && Object.hasOwn(states, next.value)) void saveReview(row, next.value, save);
    });
    card.append(form);
    findings.append(card);
  }
  status.textContent = message || (visible.length
    ? `${visible.length} of ${rows.length} recent findings shown (latest 100 maximum).`
    : rows.length ? 'No findings in that review state.' : 'No recent managed Windows findings.');
}
async function load(message) {
  findings.replaceChildren();
  rows = [];
  try {
    const data = await request(path);
    if (!Array.isArray(data.findings)) throw new Error('Invalid response');
    rows = data.findings.filter((row) => row && typeof row.id === 'string' && Number.isSafeInteger(row.revision) && Object.hasOwn(states, row.status));
    byId('signin').hidden = true;
    controls(true);
    render(message);
  } catch (error) { showError(error); }
}
function setBusy(value) {
  busy = value;
  refresh.disabled = value;
  filter.disabled = value;
  findings.querySelectorAll('button,select').forEach((input) => { input.disabled = value; });
}
async function saveReview(row, state, button) {
  if (busy) return;
  setBusy(true);
  status.textContent = 'Saving review…';
  try {
    await request(path + '/' + encodeURIComponent(row.id), 'PUT', { status: state, revision: row.revision });
    await load('Review saved.');
    refresh.focus();
  } catch (error) {
    if (error.status === 409) {
      await load('Another review changed this finding. Latest findings loaded. Check the current state before saving again.');
      refresh.focus();
    } else {
      if ([401, 403, 404].includes(error.status)) showError(error);
      else status.textContent = 'The review could not be confirmed. Refresh before saving again.';
      if (button.isConnected) queueMicrotask(() => button.focus());
      else refresh.focus();
    }
  } finally { setBusy(false); }
}
async function reload() {
  if (busy) return;
  setBusy(true);
  status.textContent = 'Loading findings…';
  await load();
  setBusy(false);
}
refresh.addEventListener('click', () => void reload());
filter.addEventListener('change', () => render());
void reload();
