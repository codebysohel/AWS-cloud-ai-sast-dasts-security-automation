(()=>{
const el=id=>document.getElementById('zt-'+id);
const node=(tag,text)=>{const n=document.createElement(tag);n.textContent=text??'';return n};
let data, filter='All',version='', seen=new Set();
const utc=s=>s?new Date(s).toISOString().replace('T',' ').slice(0,19)+' UTC':'Unknown';
function kpis(id,items){el(id).replaceChildren(...items.map(([label,value])=>{const n=node('div');n.dataset.alert=String(['Unbounded','Privilege findings','Needs review'].includes(label)&&Number(value)>0);n.append(node('strong',value),node('small',label));return n}))}
function facts(id,values){el(id).replaceChildren(...Object.entries(values).flatMap(([k,v])=>[node('dt',k),node('dd',v)]))}
function options(id,values){const select=el(id),old=select.value;select.replaceChildren(...values.map(([v,t])=>new Option(t,v)));if(values.some(([v])=>v===old))select.value=old;}
function table(head,records){const t=node('table'),h=t.createTHead().insertRow();head.forEach(v=>h.append(node('th',v)));const body=t.createTBody();records.forEach(({cells,cls='',fresh=false,title=''})=>{const r=body.insertRow();r.className=cls+(fresh?' zt-new':'');r.title=title;cells.forEach(c=>r.append(node('td',c)))});return t}
function person(){const p=data.principals[+el('person').value];if(!p)return;facts('person-info',{Boundary:p.boundary||p.boundaryStatus,'Console login':p.console==null?'Role':p.console?'Enabled':'No profile',MFA:p.mfa==null?'Not applicable':p.mfa+' device(s)','Active access keys':p.activeKeys??'Not applicable','Attached policies':p.attached.join(', ')||'None','Inline policies':p.inline.join(', ')||'None','Group policies':p.inherited.join(', ')||'None'});el('risk-info').textContent=p.risk?(p.adminPolicy?'AdministratorAccess attachment. ':'')+(p.allowed.length?'Allowed in the IAM simulation: '+p.allowed.join(', '):'Review the policy scope.'):'Selected privilege checks: '+p.simulation+'.';}
function bucket(){const b=data.buckets[+el('bucket').value];if(!b)return;facts('bucket-info',{'Snapshot':utc(b.time),'Region':b.region,'Default encryption':b.algorithm,'KMS key':b.kmsKey||'None reported','S3 bucket key':b.bucketKey??'Unknown','TLS deny':b.tls,'SSE-KMS upload deny':b.kmsPolicy,'Versioning':b.versioning,...b.publicBlock,'Status':b.error||b.status});}
function logs(){
const allow=e=>filter==='All'||e.pillar===filter||filter==='Privilege'&&e.level.startsWith('PRIVILEGE')||filter==='Encryptor'&&e.app;
const rows=data.events.filter(allow);
el('event-count').textContent=rows.length+' shown  /  '+data.total+' archived / '+data.delivered+' copied to DynamoDB';
el('events').replaceChildren(table(['UTC','Pillar','Resource','Action','Result','Evidence'],rows.map(e=>({cells:[utc(e.timestamp),e.pillar,e.resourceName,e.eventName,e.status,e.source],cls:e.level.startsWith('PRIVILEGE')?'danger':e.level==='REVIEW'?'review':'',fresh:seen.size>0&&!seen.has(e.id),title:JSON.stringify(e.details)}))));
el('volume').replaceChildren(...Object.entries(rows.reduce((a,e)=>(a[e.eventName]=(a[e.eventName]||0)+1,a),{})).sort((a,b)=>b[1]-a[1]).slice(0,5).map(([k,v])=>node('span',k+'  /  '+v)));
[...el('filters').children].forEach(b=>b.setAttribute('aria-pressed',b.textContent===filter));}
for(const f of ['All','IDENTITY','DATA','Privilege','Encryptor']){const b=node('button',f);b.onclick=()=>{filter=f;if(data)logs()};el('filters').append(b)}
el('person').onchange=person;el('bucket').onchange=bucket;
async function refresh(){try{const r=await fetch('/api/guardrail',{cache:'no-store'});if(!r.ok)throw Error();const d=await r.json();el('updated').textContent=(d.stale?'Stale  /  ':'Last collected  /  ')+utc(d.time);if(version===[d.time,d.total,d.delivered].join('|'))return;
data=d;version=[d.time,d.total,d.delivered].join('|');const users=d.principals.filter(p=>p.type==='User'),unbounded=d.principals.filter(p=>p.boundaryStatus==='UNBOUNDED');kpis('id-kpi',[['Users',users.length],['Credentialed users',users.filter(p=>p.console||p.activeKeys).length],['Unbounded',unbounded.length],['Privilege findings',d.principals.filter(p=>p.risk).length]]);
const groups=Object.entries(d.principals.reduce((o,p)=>(o[p.boundaryStatus]=(o[p.boundaryStatus]||0)+1,o),{}));
el('boundary-bars').replaceChildren(...groups.map(([k,v])=>{const n=node('div');n.className='zt-bars';n.dataset.status=k;const i=node('i');i.style.width=100*v/d.principals.length+'%';n.append(node('span',k),i,node('b',v));return n}));
options('person',d.principals.map((p,i)=>[String(i),p.type+' / '+p.name]));person();el('matrix').replaceChildren(table(['Principal','Type','Boundary','Privilege review'],d.principals.map(p=>({cells:[p.name,p.type,p.boundaryStatus,p.risk?'Review':' / '],cls:p.risk?'danger':''}))));
kpis('data-kpi',[['Audited buckets',d.buckets.length],['Default SSE-KMS',d.buckets.filter(b=>b.algorithm==='aws:kms').length],['Needs review',d.buckets.filter(b=>b.status==='REVIEW').length]]);
options('bucket',d.buckets.map((b,i)=>[String(i),b.name]));bucket();
el('routes').replaceChildren(...d.routes.map(v=>node('p',v.region+'  /  '+v.rules.map(r=>r.name+' ('+r.state+')').join(', ')+'  /  '+v.trails+' trail(s)')));el('routes').append(node('p','Timeline source: CloudTrail management event history. Delivery through staged rules awaits a logging trail and target.'));
el('edge').textContent=d.edges.length?d.edges.map(v=>v.domain+' | '+(v.enabled?'enabled':'disabled')+' | 15-minute requests: '+(v.Requests??'unavailable')+' | error %: '+(v.TotalErrorRate??'unavailable')+' | standard logging v1: '+(v.standardLogsV1??'unknown')+(v.error?' | '+v.error:'')).join(' / '):'No distributions in the account. Edge request and access-log telemetry are unavailable.';
logs();if(seen.size&&d.events.some(e=>!seen.has(e.id)))el('updated').animate([{color:'#ffb261'},{color:'#a2adbe'}],2000);seen=new Set(d.events.map(e=>e.id));
}catch(_){el('updated').textContent='Audit store unavailable  /  retrying';}finally{setTimeout(refresh,3000)}}refresh();
})();
