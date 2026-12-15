const el = id => document.getElementById(id);
const logsUrl = new URL('/select/vmui/', location.href);
if (logsUrl.hostname.endsWith('.iximiuz.com')) logsUrl.protocol = 'https:';

const request = async (path, method = 'GET', body) => {
  const response = await fetch(path, {
    method,
    headers: {'Content-Type': 'application/json'},
    body: body ? JSON.stringify(body) : undefined
  });
  return response.json();
};

const ids = value => value.split(',').map(x => x.trim()).filter(Boolean);
let hintTier = 0;
let phase = null;

async function refresh() {
  try {
    const s = await request('/api/status');
    const ready = s.logs_ready && ['incident', 'complete', 'ended'].includes(s.phase);
    const provisioning = s.phase === 'provisioning';
    phase = s.phase;
    el('phase').textContent = provisioning ? 'Preparing a new scenario'
      : ready ? 'Evidence ready' : s.phase === 'ready' ? 'Preparing' : 'Collecting evidence';
    el('scenario-number').textContent = 'Scenario ' + s.scenario_number;
    document.querySelectorAll('[data-new-scenario]').forEach(button => { button.disabled = provisioning; });
    el('lead-message').textContent = s.lead.message;
    el('lead-instruction').textContent = s.lead.instruction;
    logsUrl.hash = '/?' + new URLSearchParams({
      query: s.lead.query,
      'g0.range_input': '30m',
      'g0.relative_time': 'last_30_minutes',
      view: 'table'
    });
    el('logs').href = logsUrl.href;
    el('logs').hidden = !ready;
    el('waiting').hidden = ready;
    el('notice').textContent = s.session_notice;
    el('evidence').querySelector('button').disabled = s.phase !== 'incident';
    el('end').disabled = ['ready', 'ended', 'complete', 'provisioning'].includes(s.phase);
    el('verification').textContent = s.phase === 'complete'
      ? 'Remediation verified. Exercise complete.'
      : s.verification?.passed
      ? s.evidence_accepted
        ? 'Remediation verified. Waiting for the stable completion window.'
        : 'Remediation verified. Submit evidence to finish the exercise.'
      : s.verification?.facts?.join(' · ') || 'Verification begins after the incident.';
    el('debrief').hidden = !s.debrief;
    if (s.debrief) el('debrief-body').textContent = JSON.stringify(s.debrief, null, 2);
  } catch {
    el('health').textContent = 'Room status unavailable; retrying.';
  }
}

async function preflight() {
  try {
    const p = await request('/api/preflight');
    el('health').textContent = p.ready ? 'Services ready.' : 'Waiting for services…';
  } catch {
    el('health').textContent = 'Service check unavailable.';
  }
}

el('end').onclick = async () => {
  if (confirm('End the exercise and reveal the debrief?')) {
    await request('/api/end', 'POST');
    refresh();
  }
};

async function startNewScenario() {
  const inProgress = ['ready', 'baseline', 'incident'].includes(phase);
  const question = inProgress
    ? 'Discard this scenario and start a new one with a fresh seed? Its debrief will not be shown.'
    : 'Start a new scenario with a fresh seed? Its incident, credentials, and logs replace this one\'s.';
  if (!confirm(question)) return;
  try {
    const result = await request('/api/scenarios', 'POST', {});
    if (result.phase !== 'provisioning') throw new Error('not started');
    // A full reload drops hints, forms, and any replacement key shown for the old scenario.
    location.reload();
  } catch {
    el('health').textContent = 'The new scenario did not start. Try again.';
  }
}

document.querySelectorAll('[data-new-scenario]').forEach(button => { button.onclick = startNewScenario; });

el('hint').onclick = async () => {
  hintTier = Math.min(3, hintTier + 1);
  const response = await fetch('/api/hint', {headers: {'X-Hint-Tier': String(hintTier)}});
  el('hint-text').textContent = (await response.json()).hint;
};

el('evidence').onsubmit = async event => {
  event.preventDefault();
  const credentialIds = ids(el('credential-ids').value);
  const result = await request('/api/submit', 'POST', {
    credential_ids: credentialIds,
    event_ids: {
      action: ids(el('action-id').value),
      leak: ids(el('leak-id').value),
      privilege: ids(el('privilege-id').value),
      trace: ids(el('trace-id').value)
    }
  });
  el('feedback').textContent = result.accepted
    ? 'Evidence chain accepted.'
    : 'Missing: ' + result.missing_categories.join(', ');
  refresh();
};

preflight();
refresh();
setInterval(refresh, 5000);
setInterval(preflight, 30000);
