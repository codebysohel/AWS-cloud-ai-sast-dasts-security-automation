(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const svgNS = 'http://www.w3.org/2000/svg';
  const el = (name, value, cls) => {
    const n = document.createElement(name);
    if (value !== undefined) n.textContent = value;
    if (cls) n.className = cls;
    return n;
  };
  const svg = (name, attrs, value) => {
    const n = document.createElementNS(svgNS, name);
    Object.entries(attrs).forEach(([k,v]) => n.setAttribute(k,v));
    if (value) n.textContent=value;
    return n;
  };
  const panel = $('topology');
  const nodes = [
    ['source',75,115,'S3 Encryptor','Source & libraries','M-5-5l-5 5 5 5m10-10 5 5-5 5m-4-14-3 18'],
    ['build',223,115,'Docker Build','Container image','M-9-5l9-5 9 5v11l-9 5-9-5zM-9-5l9 5 9-5M0 0v11'],
    ['harbor',398,115,'Harbor Registry','Trivy scan','M0-11l9 4v6c0 5-5 9-9 12-4-3-9-7-9-12v-6zM-4 0l3 3 5-6'],
    ['ecr',398,293,'AWS ECR','Image registry','M-9-7l9-4 9 4-9 4zM-9-1l9 4 9-4M-9 5l9 4 9-4'],
    ['delivery',223,293,'CodePipeline','Release execution','M-9 0h18M-9-4v8m9-10v12m9-10v8'],
    ['ec2',75,293,'Amazon EC2','Production','M-8-8h16v16h-16zM-4-12v4m8-4v4m-8 16v4m8-4v4'],
    ['gate',222,208,'Integrity gate','Quarantined copy','M-8 0l5 5 10-11']
  ];
  const edges=[
    ['source','build','M99 115H194'],['build','harbor','M247 115H368'],
    ['harbor','ecr','M423 121C465 135 465 273 425 286'],
    ['ecr','delivery','M374 293H252'],['delivery','ec2','M199 293H104'],
    ['source','gate','M91 132Q130 206 193 208']
  ];
  let lab={}, feed={rows:[],health:{}}, selection='source', filter='All', first=true;
  const alarming=new Map(), seen=new Set(), ackKey='pipeline.acknowledged.v1';
  const readAck=()=>{try{return JSON.parse(localStorage.getItem(ackKey)||'[]');}catch{return [];}};
  let acknowledgements=new Set(readAck());
  const pendingKey='pipeline.openFindings.v1';
  function restoreOpen(){
    try{for(const finding of JSON.parse(localStorage.getItem(pendingKey)||'[]'))alarming.set(finding.id,finding);}catch{}
  }
  restoreOpen();
  const banner=el('aside',undefined,'topo-banner');
  banner.hidden=true;banner.setAttribute('role','alert');
  const bannerText=el('strong','CRITICAL ALERT: SUPPLY CHAIN ATTACK DETECTED IN CI/CD PIPELINE');
  const origin=el('span');const ack=el('button','Acknowledge / Reset Alert');
  banner.append(bannerText,origin,ack);document.body.prepend(banner);
  function emergency(){
    restoreOpen();
    const live=[...alarming.values()].filter(r=>!acknowledgements.has(r.id));
    document.documentElement.classList.toggle('topo-emergency',live.length>0);
    banner.hidden=!live.length;
    const saved=JSON.stringify(live.slice(-100));
    if(localStorage.getItem(pendingKey)!==saved)localStorage.setItem(pendingKey,saved);
    if(live.length)origin.textContent=live[live.length-1].source+' · '+live[live.length-1].message;
  }
  ack.onclick=()=>{alarming.forEach((_,key)=>acknowledgements.add(key));localStorage.setItem(ackKey,JSON.stringify([...acknowledgements].slice(-500)));emergency();if(panel){drawState();$('topo-beacon').classList.remove('lit');$('topo-threat').textContent='Alert acknowledged';}};
  window.addEventListener('storage',e=>{if(e.key===ackKey||e.key===pendingKey){acknowledgements=new Set(readAck());emergency();}});
  const graph=$('topo-svg'), anchors={}, paths={};
  function select(key){selection=key;drawState();}
  if(graph){
    edges.forEach(([a,b,d])=>{
      const p=svg('path',{d,class:'topo-edge '+(b==='gate'?'branch':''),'marker-end':'url(#arrow)'});
      graph.append(p);paths[b]=p;
      const dot=svg('circle',{r:3.6,class:'topo-packet',visibility:'hidden'});
      dot.append(svg('animateMotion',{path:d,dur:'1.7s',repeatCount:'indefinite'}));graph.append(dot);p.packet=dot;
    });
    nodes.forEach(([id,x,y,title,sub,icon])=>{
      const g=svg('g',{transform:'translate('+x+' '+y+')',role:'button',tabindex:'0','aria-label':title+' details',class:'topo-node'});
      g.append(svg('circle',{r:25,class:'halo'}),svg('circle',{r:18,class:'disc'}),svg('path',{d:icon,class:'glyph'}),
        svg('text',{y:37},title),svg('text',{y:51,class:'sub'},sub));
      g.onclick=()=>select(id);g.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();select(id);}};
      graph.append(g);anchors[id]=g;
    });
  }
  let trial=null;
  window.addEventListener('registry-view',e=>{trial=e.detail;
    if(trial?.node)selection=trial.node;
    drawState();
  });
  let direct,ec2Proof;
  if(graph){
    const d='M241 134Q332 187 386 266';
    direct=svg('path',{d,class:'topo-edge branch','marker-end':'url(#arrow)'});
    direct.packet=svg('circle',{r:4,class:'topo-packet'});
    direct.packet.append(svg('animateMotion',{path:d,dur:'1.2s',repeatCount:'indefinite'}));
    graph.insertBefore(direct,graph.querySelector('g'));
    graph.append(direct.packet);
    const proofPath='M385 311Q242 383 89 313';
    ec2Proof=svg('path',{d:proofPath,class:'topo-edge branch','marker-end':'url(#arrow)'});
    ec2Proof.packet=svg('circle',{r:4,class:'topo-packet'});
    ec2Proof.packet.append(svg('animateMotion',{path:proofPath,dur:'1.2s',repeatCount:'indefinite'}));
    graph.insertBefore(ec2Proof,graph.querySelector('g'));graph.append(ec2Proof.packet);
  }
  function drawState(){
    if(!graph)return;
    const evidence=trial||lab;
    window.currentRuleTopology=evidence;
    window.dispatchEvent(new CustomEvent('rule-topology',{detail:evidence}));
    const result=$('trial-result');
    result.hidden=!trial;
    if(trial){
      result.dataset.verdict=trial.state;
      const labels={harbor:'Harbor gate',ecr:'Direct ECR',scanned:'Scanned release'};
      result.textContent=labels[trial.route]+' → '+(trial.node||'Waiting')+' → '+trial.state;
    }
    direct.style.display=['ecr','scanned'].includes(trial?.route)?'':'none';direct.packet.style.display='none';
    ec2Proof.style.display=trial?.route==='ecr'&&trial?.pairId?'':'none';ec2Proof.packet.style.display='none';
    for(const path of [ec2Proof,paths.build,paths.harbor,paths.delivery,paths.ec2,direct]){
      path.classList.remove('trial-path');path.packet.setAttribute('visibility','hidden');
    }
    if(trial){
      const final=trial.state!=='RUNNING',stop=final&&!['ACCEPTED','SUCCEEDED'].includes(trial.state);
      for(const [id,g] of Object.entries(anchors)){
        const current=trial.node===id;
        g.classList.toggle('selected',selection===id);g.classList.toggle('danger',current&&stop);
        g.classList.toggle('working',current&&!final);g.setAttribute('aria-pressed',String(selection===id));
      }
      paths.gate.packet.setAttribute('visibility','hidden');paths.gate.classList.remove('blocked');
      const path={build:paths.build,harbor:paths.harbor,ecr:direct,delivery:paths.delivery,ec2:trial.pairId?ec2Proof:paths.ec2}[trial.node];
      if(path){path.classList.toggle('trial-path',!final||stop);path.packet.style.display='';path.packet.setAttribute('visibility',final?'hidden':'visible');}
      $('topo-title').textContent=nodes.find(n=>n[0]===selection)[3];
      const observation=(trial.events||[]).filter(e=>e.node===selection).slice(-1)[0];
      $('topo-detail').textContent=(selection===trial.node?trial.state+' · ':'')+(observation?.message||'No observation at this stage for this route.');
      return;
    }
    const touched=lab.events?.some(e=>e.category==='FILE_TAMPER');
    const gate=lab.events?.some(e=>e.category==='HASH_MISMATCH');
    const states={source:touched?'Copied boto3 modified':lab.steps?.snapshot==='PASSED'?'Source verified':'Source inventory',
      build:'Existing image used for lab runtime',gate:gate?'Blocked · hash mismatch':lab.steps?.runtime==='PASSED'?'Checking integrity':'Lab-only branch',
      harbor:'Outside the local lab',ecr:'Outside the local lab',delivery:'Outside the local lab',ec2:'Outside the local lab'};
    const active=lab.state==='RUNNING'?(lab.activeStage==='gate'?'gate':'source'):null;
    for(const [id,g] of Object.entries(anchors)){
      const registryAlarm=[...alarming.values()].some(r=>!acknowledgements.has(r.id)&&r.source===(id==='harbor'?'Harbor / Trivy':id==='ecr'?'AWS ECR':''));
      g.classList.toggle('selected',id===selection);g.classList.toggle('danger',!!((id==='source'&&touched)||(id==='gate'&&gate)||registryAlarm));
      g.classList.toggle('working',id===active);g.setAttribute('aria-pressed',String(id===selection));
    }
    const p=paths.gate;p.classList.toggle('blocked',!!gate);p.packet.setAttribute('visibility',active==='gate'?'visible':'hidden');
    $('topo-title').textContent=nodes.find(n=>n[0]===selection)[3];
    const context=feed.rows.find(r=>r.source===(selection==='harbor'?'Harbor / Trivy':selection==='ecr'?'AWS ECR':''));
    $('topo-detail').textContent=states[selection]+(context?' · Latest operational observation: '+context.message:'');
  }
  function render(rows){
    if(!panel)return;
    const box=$('topo-console'), position=box.scrollTop;
    const picked=rows.filter(r=>filter==='All'||r.source===filter);
    box.replaceChildren(...picked.slice(0,80).map(r=>{
      const item=el('div',undefined,'topo-row '+r.severity);
      item.append(el('time',new Date(r.time).toISOString().slice(11,19)),el('b',r.source),el('span',r.message));return item;
    }));if(!picked.length)box.append(el('p','No observations for this source.'));
    box.scrollTop=position;
    const sources=['Academic lab','Harbor / Trivy','AWS ECR'],counts=sources.map(s=>rows.filter(r=>r.source===s).length);
    $('topo-bars').replaceChildren(...sources.map((s,i)=>{
      const b=el('button');b.type='button';b.setAttribute('aria-pressed',String(filter===s));b.append(el('span',s),el('b',counts[i]));
      const meter=el('i');meter.style.width=(100*counts[i]/Math.max(1,...counts))+'%';b.append(meter);
      b.onclick=()=>{filter=filter===s?'All':s;render(rows);};return b;
    }));
    const last=rows.find(r=>r.severity==='critical');
    $('topo-beacon').classList.toggle('lit',!banner.hidden);
    $('topo-threat').textContent=banner.hidden?(last?'Recorded detection':'Monitoring'):'Critical alert active';
    $('topo-finding').textContent=last?last.source+' · '+last.message:'Awaiting integrity evidence.';
    $('topo-health').textContent=Object.values(feed.health).join(' / ');
    $('topo-count').textContent=String(picked.length);
    drawState();
  }
  const observedTransitions=new Set(), packetTimers={};
  function advance(){
    for(const t of feed.transitions||[]){
      if(observedTransitions.has(t.id))continue;
      observedTransitions.add(t.id);
      if(!graph||first||Date.now()-t.time>120000)continue;
      const packet=paths[t.target].packet;
      packet.style.fill='#2b66f5';packet.setAttribute('visibility','visible');
      clearTimeout(packetTimers[t.target]);
      packetTimers[t.target]=setTimeout(()=>packet.setAttribute('visibility','hidden'),2000);
    }
  }
  let prev='', feedAt=0, errorCount=0;
  async function refresh(){
    try{
      const json=async url=>{const r=await fetch(url,{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);return r.json();};
      lab=await json('/api/attack-lab');
      if(Date.now()-feedAt>2500){feed=await json('/api/topology-feed');feedAt=Date.now();advance();}
      const registry=(window.registryObservations||[]);
      const local=(lab.events||[]).map((e,i)=>({id:lab.id+':'+i,time:e.time,source:'Academic lab',message:e.message,
        severity:e.category==='HASH_MISMATCH'||e.category==='FILE_TAMPER'?'critical':e.level==='ALERT'?'warning':'info'}));
      const rows=local.concat(feed.rows,registry).sort((a,b)=>Date.parse(b.time)-Date.parse(a.time));
      for(const r of rows){
        if(r.severity!=='critical'||seen.has(r.id))continue;
        seen.add(r.id);
        if((!first&&!r.id.includes(':registry:'))||Date.now()-Date.parse(r.time)<90000)alarming.set(r.id,r);
      }
      emergency();
      const signature=JSON.stringify([rows,lab.activeStage,lab.state,feed.health,banner.hidden]);
      if(prev!==signature){render(rows);prev=signature;}
      first=false;errorCount=0;
    }catch(e){errorCount++;if($('topo-health'))$('topo-health').textContent='Telemetry unavailable · retrying';prev='';}
    setTimeout(refresh,errorCount?3000:lab.state==='RUNNING'?500:1800);
  }
  refresh();
})();

