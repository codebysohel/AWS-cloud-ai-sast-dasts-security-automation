(() => {
  const $=id=>document.getElementById(id);
  const view=$('trial-view'), status=$('trial-status');
  let runs=[],comparison=[],showPair=false,signature='',sending=false;
  const requestedRoute=new URLSearchParams(location.search).get('route');
  if(view)view.value=['harbor','ecr','scanned'].includes(requestedRoute)?requestedRoute:sessionStorage.getItem('registry-view')||'';
  let waiting=null,timer,queue=[],displayKey='',expected='',playing=false;
  function paint(r){window.dispatchEvent(new CustomEvent('registry-view',{detail:r}));}
  function animate(r){
    const key=[r?.id,r?.route,r?.events?.length,r?.state,r?.finished].join(':');
    if(key===displayKey)return;
    displayKey=key;
    if(!r?.id||r.id!==expected){
      clearTimeout(timer);queue=[];playing=false;paint(r);return;
    }
    for(const evt of r.events){
      if(evt.node===seenStage||stagesSeen.has(evt.node))continue;
      stagesSeen.add(evt.node);seenStage=evt.node;
      queue.push({...r,state:'RUNNING',node:evt.node,events:r.events.slice(0,r.events.indexOf(evt)+1)});
    }
    if(r.finished)queue.push(r);
    function step(){
      playing=false;
      if(!queue.length)return;
      playing=true;paint(queue.shift());timer=setTimeout(step,680);
    }
    if(!playing)step();
  }
  const stagesSeen=new Set();let seenStage='';
  function render(){
    if(!view)return;
    const current=(showPair?comparison:runs).find(x=>x.route===view.value);
    const r=waiting&&view.value===waiting.route&&current?.id!==waiting.id?{...waiting,state:'RUNNING',events:[]}:current;
    if(current?.id===waiting?.id)waiting=null;
    animate(view.value?(r||{route:view.value,state:'IDLE',events:[]}):null);
    status.textContent=r? r.state+' · '+r.id : view.value?'No recorded run for this route.':'Showing the original quarantine scenario.';
    const pair=comparison;
    const same=pair.length===2&&pair[0].pairId===pair[1].pairId;
    const compare=$('comparison-results');compare.replaceChildren();
    if(same){
      compare.append(document.createTextNode('Jinja2 rollback comparison · '));
      for(const lane of pair){
        const b=document.createElement('button');b.textContent=lane.route.toUpperCase()+' · '+lane.state;
        b.onclick=()=>{showPair=true;view.value=lane.route;render();};compare.append(b);
      }
    }
    const stats=[];
    if(r){
      stats.push(r.events.length+' observations');
      if(r.route==='harbor'){
        if(r.counts)for(const name of ['Critical','High','Medium','Low','Unknown'])stats.push(name+' '+(Object.entries(r.counts).find(([k])=>k.toLowerCase()===name.toLowerCase())?.[1]||0));
        if(r.registryLogs)stats.push(r.registryLogs.length+' matched HTTP records');
      }else if(r.cveVerdict)stats.push(r.cveVerdict);
    }
    $('trial-analytics').replaceChildren(...stats.map(t=>{const n=document.createElement('span');n.textContent=t;return n;}));
    const chart=$('trial-chart');chart.replaceChildren();
    if(r?.counts){
      const max=Math.max(1,...Object.values(r.counts));
      for(const [name,n] of Object.entries(r.counts)){
        const row=document.createElement('div'),label=document.createElement('span'),bar=document.createElement('i');
        label.textContent=name+' findings: '+n;bar.style.width=(n/max*100)+'%';row.append(label,bar);chart.append(row);
      }
    }
    $('trial-log').textContent=r?[...r.events.map(e=>e.time+'  '+e.source+'  '+e.message+'  '+JSON.stringify(Object.fromEntries(Object.entries(e).filter(([k])=>!['time','source','message','node'].includes(k))))),
      ...(r.registryLogs||[]).map(x=>x.timestamp+'  '+x.method+' '+x.path+'  HTTP '+x.status),
      ...(r.findings||[]).map(x=>[x.id,x.package,x.version,x.severity].join('  '))].join('\n'):'';
  }
  if(view){
    const scenario=$('lab-scenario'),title=$('scenario-title'),summary=$('scenario-summary'),scope=$('scenario-scope');
    const original=[title.textContent,summary.textContent,scope.textContent];
    function describe(){
      const text=scenario.value==='compare'?['Transitive dependency rollback','Compare the same pinned Jinja2 inventory fixture in Harbor and ECR. Both registry trials start together.','The fixture declares Jinja2 2.10 in package metadata. The isolated EC2 container executes a reviewed marker with networking disabled.']:original;
      [title,summary,scope].forEach((n,i)=>n.textContent=text[i]);
      if(scenario.value==='compare')$('lab-run').disabled=false;
    }
    scenario.addEventListener('change',describe);
    if(new URLSearchParams(location.search).get('scenario')==='rollback'){scenario.value='compare';view.value='ecr';showPair=true;describe();}
    view.onchange=()=>{showPair=false;sessionStorage.setItem('registry-view',view.value);render();};
    $('lab-run').addEventListener('click',()=>{view.value='';view.onchange();});
    async function launch(route){
      if(sending)return;
      sending=true;
      try{
        const res=await fetch('/api/registry-trials/'+route,{method:'POST',headers:{'X-Dashboard-Request':'1'}});
        const d=await res.json();if(!res.ok)throw Error(d.detail||res.status);
        route=d.route;waiting={id:d.id,route};expected=d.id;stagesSeen.clear();seenStage='';displayKey='';view.value=route;view.onchange();status.textContent='Starting '+route+' trial…';
      }catch(e){status.textContent=e.message;}finally{sending=false;}
    }
    for(const r of ['harbor','ecr','scanned'])$('trial-'+r).onclick=()=>launch(r);
    window.addEventListener('start-comparison',()=>launch('compare'));
  }
  async function poll(){
    let delay=1800;
    try{
      const res=await fetch('/api/registry-trials',{cache:'no-store'});if(!res.ok)throw Error('Registry evidence unavailable');
      const d=await res.json();
      const active=d.runs.find(r=>r.state==='RUNNING');
      if(view&&!active?.pairId&&active&&active.route!==view.value&&(!signature||!runs.some(r=>r.id===active.id))){
        view.value=active.route;sessionStorage.setItem('registry-view',active.route);
      }
      runs=d.runs;comparison=d.comparison||[];
      if(view)for(const route of ['harbor','ecr','scanned'])$('trial-'+route).disabled=sending||d.pipeline||d.activeRoutes.includes(route)||d.activeRoutes.includes('scanned')||(route==='scanned'&&(d.busy||d.quarantine));
      if(d.busy)delay=350;
      const next=JSON.stringify([runs,comparison.map(r=>[r.id,r.state,r.events.length])]);
      if(next!==signature){
        signature=next;
        window.registryObservations=runs.filter(r=>r.route!=='scanned').flatMap(r=>r.events.filter(e=>e.node===r.route).map((e,i)=>({
          id:r.id+':registry:'+i,time:e.time,source:r.route==='harbor'?'Harbor / Trivy':'AWS ECR',
          message:'Registry trial · '+e.source+' · '+e.message,severity:e.source==='Security gate'&&e.message.startsWith('Blocked:')?'critical':['AWS ECR API','ECR registry'].includes(e.source)&&!['ACCEPTED','SUCCEEDED'].includes(r.state)?'warning':'info'
        })));
        render();
      }
    }catch(e){if(status)status.textContent=e.message;}
    setTimeout(poll,delay);
  }
  poll();
})();

