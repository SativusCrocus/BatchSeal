'use strict';
const $=s=>document.querySelector(s), $$=s=>Array.from(document.querySelectorAll(s));
let selected=null, proposal=null, generation=0;
const token=$('meta[name=batchseal-token]').content;
const rails=['UK_CSV_NATWEST_BANKLINE','UK_BACS_STD18','ISO20022_PAIN001','UK_CSV_BARCLAYS_NET','UK_CSV_LLOYDS','UK_CSV_HSBCNET','UK_CSV_SANTANDER','NACHA','AU_ABA','CA_CPA005'];
$$('.rail').forEach(el=>rails.forEach(r=>el.add(new Option(r.replaceAll('_',' '),r))));
function status(text,error=false){$('#status').textContent=text;$('#status').classList.toggle('error',error);}
function secretsClear(){ $$('input[type=password]').forEach(i=>i.value=''); }
function clearClient(){generation++;selected=null;proposal=null;secretsClear();['#propose-form','#approve-form','#verify-form','#review-form','#export-form','#checkpoint-form','#backup-form','#archive-form','#rotation-form'].forEach(id=>$(id).reset());$('#client-label').textContent='No client selected';$('#trust-state').textContent='Trust checkpoint not loaded';['#beneficiary-list','#history-list','#findings'].forEach(s=>$(s).replaceChildren());$('#decision').hidden=true;$('#proposal-preview').textContent='No proposal loaded.';$('#checkpoint-preview').textContent='Select a client.';$('#record-id').replaceChildren();}
async function api(action,body={},bound=true){
 if(bound&&!selected)throw Error('Select a client first.');
 const context=bound?{client_slug:selected.client_slug,context:selected.context,expected_head:selected.head}:{};
 const response=await fetch('/api/practice',{method:'POST',headers:{'Content-Type':'application/json','X-BatchSeal-Token':token},body:JSON.stringify({...context,...body,action})});
 const data=await response.json();if(!response.ok)throw Error(data.error+' — '+(data.action||'Check inputs and reselect the client to refresh its state.'));return data;
}
function table(target,headers,rows){const host=$(target);host.replaceChildren();if(!rows.length){const p=document.createElement('p');p.textContent='No records yet. Complete the next onboarding step to begin.';host.append(p);return;}const t=document.createElement('table'),head=t.createTHead().insertRow();headers.forEach(v=>{const th=document.createElement('th');th.scope='col';th.textContent=v;head.append(th);});const b=t.createTBody();rows.forEach(row=>{const tr=b.insertRow();row.forEach(v=>{const td=tr.insertCell();td.textContent=String(v??'—');});});host.append(t);}
async function refreshClients(){const d=await api('list',{},false), el=$('#client'),keep=el.value;el.replaceChildren(new Option('Choose a client',''));d.clients.forEach(c=>el.add(new Option(c.client_name+(c.archived?' · archived':''),c.client_slug)));el.value=keep;$('#client-count').textContent=d.clients.length;$('#check-count').textContent=d.clients.reduce((n,c)=>n+(c.verification_count||0),0);$('#incident-count').textContent=d.clients.reduce((n,c)=>n+(c.incidents||0),0);table('#client-list',['Client','State','Checks','Held / blocked'],d.clients.map(c=>[c.client_name,c.archived?'Archived':'Active',c.verification_count,c.incidents]));}
async function selectClient(slug){clearClient();if(!slug)return;const epoch=generation;const d=await api('select',{client_slug:slug},false);if(epoch!==generation)return;selected=d;$('#client').value=slug;render();status('Selected '+d.client_name+'. Verify this client context before each operation.');}
function proposalText(p){const b=p.body;return [b.payee_name,'Reference: '+b.payee_id,'Account: '+b.account_masked,'Profile: '+b.rail,'Verified by: '+b.oob_verification.verified_by,'Baseline (minor units): '+b.historical_amounts_cents.join(', '),'Account fingerprint: '+b.account_fingerprint,'Proposal digest: '+p.event_hash].join('\n');}
function render(){if(!selected)return;$('#client-label').textContent=selected.client_name+' / '+selected.client_slug;$('#trust-state').textContent=selected.checkpoint_current?'CURRENT REVIEWED CHECKPOINT':'CHECKPOINT MISSING OR STALE · VERIFICATION BLOCKS';$('#checkpoint-preview').textContent=JSON.stringify(selected.checkpoint_candidate,null,2);table('#beneficiary-list',['Reference','Beneficiary','Masked account','Profile'],selected.beneficiaries.map(b=>[b.payee_id,b.payee_name,b.account_masked,b.rail]));table('#history-list',['Time','Decision','File digest','Review'],selected.history.map(r=>[r.created_at,r.report.decision,r.report.file_sha256.slice(0,16),r.review?'Reviewed; decision unchanged':'Not reviewed']));$('#record-id').replaceChildren();selected.history.forEach(r=>$('#record-id').add(new Option(r.created_at+' · '+r.report.decision,r.id)));}
function download(name,bytes,type='application/octet-stream'){const url=URL.createObjectURL(new Blob([bytes],{type})),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function downloadResult(d){download(d.filename,Uint8Array.from(atob(d.file_b64),c=>c.charCodeAt(0)));}
async function file64(file,limit=8*1024*1024){if(!file)throw Error('Choose a file first.');if(file.size>limit)throw Error('File exceeds the 8 MiB local input limit.');const bytes=new Uint8Array(await file.arrayBuffer());let text='';for(let i=0;i<bytes.length;i+=8192)text+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(text);}
async function jsonFile(file){if(!file||file.size>1024*1024)throw Error('Choose a JSON file smaller than 1 MiB.');return JSON.parse(await file.text());}
function values(form){return Object.fromEntries(new FormData(form).entries());}
function bindForm(id,fn){$(id).addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget,epoch=generation;const controls=$$('button');controls.forEach(b=>b.disabled=true);$('#client').disabled=true;try{await fn(form,e.submitter,epoch);}catch(err){status(err.message,true);}finally{secretsClear();controls.forEach(b=>b.disabled=false);$('#client').disabled=false;}});}
function button(id,fn){$(id).addEventListener('click',async()=>{try{await fn();}catch(err){status(err.message,true);}});}
$$('nav button').forEach(b=>b.addEventListener('click',()=>{$$('.panel').forEach(p=>p.hidden=p.id!==b.dataset.panel);$$('nav button').forEach(x=>x.removeAttribute('aria-current'));b.setAttribute('aria-current','page');}));
$('#client').addEventListener('change',e=>selectClient(e.target.value).catch(err=>status(err.message,true)));
button('#lock',()=>{clearClient();$('#client').value='';status('Client selection and browser secrets cleared. Stop the server to end the local session.');});
button('#new-client',()=>$('#create-dialog').showModal());button('#cancel-create',()=>{secretsClear();$('#create-dialog').close();});$('#create-dialog').addEventListener('close',secretsClear);
bindForm('#create-form',async form=>{const v=values(form);await api('create',v,false);$('#create-dialog').close();form.reset();await refreshClients();await selectClient(v.client_slug);});
button('#sample',()=>download('synthetic-example.csv','BACS,123456,12345678,Example Supplies,1.01,INV1\n','text/csv'));
bindForm('#propose-form',async form=>{const v=values(form);v.history=[Number(v.amount)];delete v.amount;const d=await api('propose',v);proposal=d.proposal;$('#proposal-preview').textContent=proposalText(proposal);status('Blinded proposal created. The Approver must review it before countersigning.');form.elements.account_id.value='';});
button('#load-proposal',async()=>{const epoch=generation,d=await api('pending');if(epoch!==generation)return;proposal=d.proposal;$('#proposal-preview').textContent=proposalText(proposal);});
bindForm('#approve-form',async form=>{if(!proposal)throw Error('Load and review the pending proposal first.');const slug=selected.client_slug;await api('approve',{approver_passphrase:form.elements.approver_passphrase.value,proposal,confirmed_event_hash:proposal.event_hash});await selectClient(slug);status('Approved. Independently review and import the new checkpoint before verification.');form.reset();});
bindForm('#checkpoint-form',async form=>{await api('checkpoint',{checkpoint:await jsonFile(form.elements.file.files[0]),confirmation:form.elements.confirmation.value});await selectClient(selected.client_slug);status('Reviewed checkpoint imported. Keep its independent external copy current.');form.reset();});
button('#checkpoint-export',()=>{if(!selected)throw Error('Select a client.');download(selected.client_slug+'-checkpoint-candidate.json',JSON.stringify(selected.checkpoint_candidate,null,2),'application/json');status('Candidate exported. Independently review it; exporting does not establish trust.');});
bindForm('#verify-form',async form=>{const v=values(form);v.file_b64=await file64(form.elements.file.files[0]);delete v.file;const d=await api('verify',v),r=d.record.report;const el=$('#decision');el.replaceChildren();el.hidden=false;el.className='decision '+(r.decision==='PASS'?'':r.decision==='HOLD_FOR_APPROVAL'?'hold':'block');const h=document.createElement('h2');h.textContent=r.decision.replaceAll('_',' ');const p=document.createElement('p');p.textContent=r.decision==='PASS'?'No findings under the implemented checks. Confirm exact file bytes and your normal release controls.':r.decision==='HOLD_FOR_APPROVAL'?'Do not release until the findings have been independently investigated.':'Do not release. Resolve the critical findings or trust state and run a new verification.';el.append(h,p);table('#findings',['Rule','Severity','Finding'],r.findings.map(f=>[f.rule_id,f.severity,f.message]));selected.history.push(d.record);render();await refreshClients();status('Verification recorded for '+selected.client_name+'. No payment has been authorised.');form.elements.file.value='';});
bindForm('#review-form',async form=>{await api('review',values(form));await selectClient(selected.client_slug);status('Review recorded. The original decision is unchanged.');form.reset();});
bindForm('#export-form',async form=>{downloadResult(await api('export',values(form)));status('Client evidence pack exported. Verify with an independent checkpoint.');});
bindForm('#backup-form',async form=>{downloadResult(await api('backup',values(form)));status('Encrypted client backup downloaded. Test recovery with the external checkpoint.');});
bindForm('#restore-form',async form=>{const v=values(form);v.file_b64=await file64(form.elements.file.files[0],8*1024*1024+1024);v.checkpoint=await jsonFile(form.elements.checkpoint.files[0]);delete v.file;await api('restore',v,false);await refreshClients();await selectClient(v.client_slug);form.reset();status('Restored into a new vault. Independently review and import its checkpoint.');});
bindForm('#archive-form',async(form,submitter)=>{const slug=selected.client_slug;await api(submitter.name,values(form));await refreshClients();await selectClient(slug);status('Client '+(submitter.name==='archive'?'archived. Verification and changes are disabled.':'restored to active.'));form.reset();});
bindForm('#license-form',async form=>{const response=await fetch('/api/license',{method:'POST',headers:{'Content-Type':'application/json','X-BatchSeal-Token':token},body:JSON.stringify({action:'activate',license:await jsonFile(form.elements.file.files[0])})});const d=await response.json();if(!response.ok)throw Error(d.error);$('#license-status').textContent=JSON.stringify(d);status('Offline entitlement updated. Payment security rules are unchanged.');});
refreshClients().catch(err=>status(err.message,true));
let idleTimer;function resetIdle(){clearTimeout(idleTimer);idleTimer=setTimeout(()=>{clearClient();$('#client').value='';status('Selection and secrets cleared after 10 minutes of inactivity.');},600000);}['keydown','pointerdown'].forEach(event=>document.addEventListener(event,resetIdle));resetIdle();

bindForm('#rotation-form',async(form,submitter)=>{const d=await api(submitter.name,values(form));await selectClient(selected.client_slug);status(d.status.replaceAll('_',' '));form.reset();});

async function licenseStatus(){const r=await fetch('/api/license',{method:'POST',headers:{'Content-Type':'application/json','X-BatchSeal-Token':token},body:JSON.stringify({action:'status'})});const d=await r.json();if(!r.ok)throw Error(d.error);$('#license-status').textContent='Tier: '+d.tier+' · '+d.reason+' · Installation ID: '+d.device_id;}
$('nav button[data-panel=licensing]').addEventListener('click',()=>licenseStatus().catch(e=>status(e.message,true)));

const menuToggle = $('#menu-toggle');
menuToggle.addEventListener('click', () => {
  const expanded = menuToggle.getAttribute('aria-expanded') === 'true';
  menuToggle.setAttribute('aria-expanded', String(!expanded));
});
$('#workspace-nav').addEventListener('click', event => {
  if (!event.target.closest('button') || !menuToggle.offsetWidth) return;
  menuToggle.setAttribute('aria-expanded', 'false');
  const heading = $('.panel:not([hidden]) h1');
  if (heading) {
    heading.tabIndex = -1;
    heading.focus({preventScroll:true});
    heading.scrollIntoView({block:'center'});
  }
});
