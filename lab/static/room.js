const el=id=>document.getElementById(id);
const logsUrl=new URL('/logs/',location.href);
if(logsUrl.hostname.endsWith('.iximiuz.com'))logsUrl.protocol='https:';
el('logs').href=logsUrl.href;
const request=async(path,method='GET',body)=>{const response=await fetch(path,{method,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});return response.json()};
let hintTier=0;
async function refresh(){
  try{
    const s=await request('/api/status');
    el('phase').textContent=s.phase;
    el('notice').textContent=s.session_notice;
    el('alert').hidden=!s.alert;
    el('alert').textContent=s.alert||'';
    el('start').disabled=s.phase!=='ready';
    el('evidence').querySelector('button').disabled=s.phase!=='incident';
    el('end').disabled=s.phase==='ready'||s.phase==='ended'||s.phase==='complete';
    el('verification').textContent=s.verification?.facts?.join(' · ')||'Verification begins after the incident.';
    el('debrief').hidden=!s.debrief;
    if(s.debrief)el('debrief-body').textContent=JSON.stringify(s.debrief,null,2);
  }catch{el('health').textContent='Room status unavailable; retrying.'}
}
async function preflight(){try{const p=await request('/api/preflight');el('health').textContent=p.ready?'Services ready: credential API, diagnostics, customer journey.':'Waiting for services: '+JSON.stringify(p.checks)}catch{el('health').textContent='Service check unavailable.'}}
el('start').onclick=async()=>{await request('/api/start','POST');refresh()};
el('end').onclick=async()=>{if(confirm('End the exercise and reveal the debrief?')){await request('/api/end','POST');refresh()}};
el('hint').onclick=async()=>{hintTier=Math.min(3,hintTier+1);const response=await fetch('/api/hint',{headers:{'X-Hint-Tier':String(hintTier)}});el('hint-text').textContent=(await response.json()).hint};
el('evidence').onsubmit=async event=>{event.preventDefault();const ids=value=>value.split(',').map(x=>x.trim()).filter(Boolean);const result=await request('/api/submit','POST',{credential_ids:ids(el('credential-ids').value),event_ids:{action:ids(el('action-id').value),leak:ids(el('leak-id').value),privilege:ids(el('privilege-id').value),trace:ids(el('trace-id').value)}});el('feedback').textContent=result.accepted?'Evidence chain accepted. Complete containment and watch verification.':'Missing: '+result.missing_categories.join(', ');refresh()};
preflight();refresh();setInterval(refresh,5000);setInterval(preflight,30000);
