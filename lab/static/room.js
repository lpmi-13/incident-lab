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
let inspectedId = null;
let phase = null;

function showCredential(row) {
  inspectedId = row.credential_id;
  el('detail-id').textContent = row.credential_id;
  el('detail-owner').textContent = row.display_name;
  el('detail-name').textContent = row.name;
  el('detail-kind').textContent = row.kind;
  el('detail-scopes').textContent = row.scopes.join(', ');
  el('detail-state').textContent = row.state;
  el('credential-detail').hidden = false;
  el('rotate-credential').hidden = row.kind !== 'human' || !['active', 'revoked'].includes(row.state);
  el('rotate-credential').textContent = row.state === 'revoked'
    ? 'Issue a replacement for this revoked human key' : 'Rotate this human key';
  el('service-guidance').hidden = row.kind !== 'service';
}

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
    el('contain-panel').hidden = !s.evidence_accepted;
    el('rotate-credential').disabled = s.phase !== 'incident';
    el('end').disabled = ['ready', 'ended', 'complete', 'provisioning'].includes(s.phase);
    el('verification').textContent = s.phase === 'complete'
      ? 'Rotation verified. Exercise complete.'
      : s.verification?.passed
      ? s.evidence_accepted
        ? 'Rotation verified. Waiting for the stable completion window.'
        : 'Rotation verified. Submit evidence to finish the exercise.'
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
    ? 'Evidence chain accepted. Inspect and contain the identified credential.'
    : 'Missing: ' + result.missing_categories.join(', ');
  if (result.accepted) {
    el('contain-panel').hidden = false;
    el('contain-panel').open = true;
    if (credentialIds.length === 1) el('contain-id').value = credentialIds[0];
  }
  refresh();
};

el('contain-id').oninput = () => {
  inspectedId = null;
  el('credential-detail').hidden = true;
  el('replacement-detail').hidden = true;
  el('contain-feedback').textContent = '';
};

el('inspect-credential').onsubmit = async event => {
  event.preventDefault();
  const id = el('contain-id').value.trim();
  try {
    const result = await request('/api/credentials/' + encodeURIComponent(id));
    if (result.error) {
      el('credential-detail').hidden = true;
      el('contain-feedback').textContent = result.error === 'credential_not_in_accepted_evidence'
        ? 'This credential was not in the accepted evidence.'
        : 'Credential inspection is unavailable. Try again.';
      return;
    }
    el('contain-feedback').textContent = 'Check these details before containment.';
    showCredential(result);
  } catch {
    el('contain-feedback').textContent = 'Credential inspection is unavailable. Try again.';
  }
};

el('rotate-credential').onclick = async () => {
  if (!inspectedId || inspectedId !== el('contain-id').value.trim()) return;
  if (!confirm('Rotate human credential ' + inspectedId + '? The old key will be disabled after the replacement works.')) return;
  try {
    const result = await request('/api/credentials/' + encodeURIComponent(inspectedId) + '/rotate', 'POST');
    if (result.error) {
      el('contain-feedback').textContent = result.error === 'service_requires_rotation'
        ? 'This service key needs rotation in the edge terminal.'
        : 'Rotation did not complete. Inspect the key again or try later.';
      return;
    }
    el('detail-state').textContent = result.state;
    el('rotate-credential').hidden = true;
    el('replacement-id').textContent = result.replacement_id;
    el('replacement-secret').textContent = result.replacement_secret;
    el('replacement-detail').hidden = false;
    el('contain-feedback').textContent = 'Rotation completed. Verification is running.';
    refresh();
  } catch {
    el('contain-feedback').textContent = 'Rotation status is unknown. Inspect the key before retrying.';
  }
};

preflight();
refresh();
setInterval(refresh, 5000);
setInterval(preflight, 30000);
