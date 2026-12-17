(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const services = ['ECR','CodePipeline','EC2'];
  const colors = {ECR:'var(--green)',CodePipeline:'var(--normal)',EC2:'var(--green)',
    INFO:'var(--green)',SUCCESS:'var(--green)',WARN:'var(--amber)',ERROR:'var(--red)',STATE_CHANGE:'var(--normal)'};
  const levels = ['INFO','SUCCESS','WARN','ERROR','STATE_CHANGE'];
  const fmt = ms => new Date(ms).toISOString().slice(11,19);
  const full = ms => new Date(ms).toISOString();
  const sum = obj => Object.values(obj).reduce((a,b)=>a+b,0);
  let cursor=-1, version=0, timer, last, picked='', rendered='', deltaTimer;
  let filters={};
  function element(tag,text='',cls='') {
    const node=document.createElement(tag); node.className=cls; node.textContent=text;return node;
  }
  function tone(node,color){node.style.setProperty('--tone',colors[color]||color);}
  function button(label,cls,tip,callback) {
    const b=element('button',label,cls); b.type='button'; b.title=tip;b.setAttribute('aria-label',tip);b.onclick=callback;return b;
  }
  function flash(node) {
    node.classList.remove('flash');void node.offsetWidth;node.classList.add('flash');
    setTimeout(()=>node.classList.remove('flash'),2350);
  }
  function queryFilter(next) {
    filters=JSON.stringify(filters)===JSON.stringify(next)?{}:next;
    picked='';rendered='';poll();
  }
  function selectable(node, f) {
    node.setAttribute('aria-pressed',Object.entries(f).every(([k,v])=>filters[k]===v));
    node.dataset.control=JSON.stringify(f);return node;
  }
  function bar(fraction,color) {
    const m=element('span','','meter'),i=element('i');tone(i,color);i.style.width=(100*fraction)+'%';m.append(i);return m;
  }
  function kpis(d) {
    // Read the existing analytics response. Gauge scales use actual selected-window totals.
    const total=sum(d.services), alerts=services.reduce((n,s)=>n+d.severity[s].ERROR+d.severity[s].WARN,0);
    const values=[total,...services.map(s=>d.services[s]),d.rate,alerts];
    const titles=['Total log entries','ECR logs','CodePipeline logs','EC2 logs','Ingestion rate','Errors & alerts'];
    const hints=['Selected window','Registry events','Delivery events','Instance events','Entries / last 60 s','ERROR + WARN'];
    const scale=[Math.max(1,total),...services.map(()=>Math.max(1,total)),Math.max(1,total,d.rate),Math.max(1,total)];
    values.forEach((val,i)=>{
      let m=$('metrics').children[i];
      if(!m){
        m=element('div','','metric');
        const face=element('div','','gauge-body');
        const dial=element('div','','gauge-dial');dial.setAttribute('aria-hidden','true');
        dial.append(element('i','','gauge-needle'),element('i','','gauge-hub'));
        face.append(element('strong'),dial,element('span',hints[i],'gauge-caption'),element('small'));
        m.append(element('span',titles[i],'metric-title'),face);$('metrics').append(m);
      }
      const previous=Number(m.dataset.value),face=m.children[1];
      m.dataset.value=val;face.children[0].textContent=val;
      face.children[1].style.setProperty('--angle',(180*Math.min(1,val/scale[i]))+'deg');
      face.children[3].textContent='Scale 0–'+scale[i];
      m.style.setProperty('--tone',i===5&&alerts?'var(--red)':'var(--green)');
      if(i<4?(i===0?sum(d.arrivals):d.arrivals[services[i-1]])>0:last&&val>previous)flash(m);
    });
  }
  function volume(d) {
    const max=Math.max(1,...Object.values(d.services));
    $('service-bars').replaceChildren(...services.map(s=>{
      const f={service:s}, b=selectable(button(s,'',s+' · '+d.services[s]+' entries',()=>queryFilter(f)),f);
      tone(b,s);b.append(element('b',d.services[s]),bar(d.services[s]/max,'var(--green)'));if(d.arrivals[s])flash(b);return b;
    }));
    const high=Math.max(1,...d.buckets.map(b=>sum(b.counts)));
    $('histogram').replaceChildren(...d.buckets.map(b=>{
      const f={bucket:b.time},tip=fmt(b.time)+' UTC · '+services.map(s=>s+' '+b.counts[s]).join(' / ');
      const col=selectable(button('','bucket',tip,()=>queryFilter(f)),f);
      services.forEach(s=>{const v=element('i','','slab');tone(v,s);v.style.height=100*b.counts[s]/high+'%';col.append(v);});
      if(d.hot.bucket.includes(b.time))flash(col);return col;
    }));
    $('interval').textContent=(d.step/60000)+' min buckets · peak '+(Math.max(...d.buckets.map(b=>sum(b.counts)))) ;
    $('axis').replaceChildren(element('span',fmt(d.buckets[0].time).slice(0,5)+' UTC'),element('span','CloudWatch ingestion time'),element('span',fmt(d.now).slice(0,5)));
  }
  function ranking(d) {
    const rows=d.signatures.map(([name,n])=>{
      const f={action:name};const b=selectable(button('','rank',name+' · '+n,()=>queryFilter(f)),f);
      b.append(element('span',name),bar(n/d.signatures[0][1],'var(--green)'),element('b',n));
      if(d.hot.sig.includes(name))flash(b);return b;
    });
    $('ranking').replaceChildren(...(rows.length?rows:[element('p','No service events in this window.','empty')]));
  }
  function diagram(d) {
    const children=[];
    services.forEach((s,i)=>{
      const e=d.flow[s];
      if(i){const edge=element('i','','edge');tone(edge,s);
        if(e?.added && d.flow[services[i-1]])edge.classList.add('transit');children.push(edge);}
      const f={service:s,...(e?.run?{flowRun:e.run}:{})};
      const b=selectable(button('','node',s+' · inspect events for this release',()=>queryFilter(f)),f);tone(b,e?.level==='ERROR'?'ERROR':e?.level==='WARN'?'WARN':s); b.dataset.level=e?.level||'';
      b.append(element('strong',s),element('b',e?.count||0),element('span',e?.state||'Waiting'),element('small',e?fmt(e.time)+' UTC':'No event'));
      if(e?.added)flash(b);children.push(b);
    });
    $('flow').replaceChildren(...children);
    const trace=Object.values(d.flow)[0];$('flow-tag').textContent=trace?'Release · '+trace.tag:'Waiting for a correlated release in this window.';
  }
  function distribution(d) {
    $('distribution').replaceChildren(...services.map(s=>{
      const row=element('div','','dist'),stack=element('div','','stack');
      row.append(element('span',s),stack,element('b',d.services[s]));
      levels.forEach(l=>{const n=d.severity[s][l];if(!n)return;
        const f={service:s,level:l},b=selectable(button('','segment',s+' · '+l+' · '+n,()=>queryFilter(f)),f);
        b.style.width=(100*n/d.services[s])+'%';tone(b,l);if(d.hot.level.includes(s+' '+l))flash(b);stack.append(b);});
      return row;
    }));
    $('legend').replaceChildren(...levels.map(l=>{
      const f={level:l},b=selectable(button(l,'','Filter '+l,()=>queryFilter(f)),f);tone(b,l);return b;
    }));
  }
  function details(e) {
    const panel=$('fields');panel.replaceChildren();
    if(!e){panel.append(element('dd','Select an event.'));return;}
    const pairs={Action:e.action,Service:e.service,State:e.state,Classification:e.level,
      Logged:full(e.time),Ingested:full(e.ingested),Stream:e.stream,Tag:e.tag,Digest:e.digest,Execution:e.execution,
      Instance:e.instance,Command:e.command,Job:e.job,Error:e.error,'Event ID':e.id};
    Object.entries(pairs).forEach(([k,v])=>{if(v)panel.append(element('dt',k),element('dd',v));});
  }
  function feed(d) {
    const box=$('feed'),pos=box.scrollTop;const selection=d.feed.find(e=>e.id===picked)||d.feed[0];
    $('services-tab').setAttribute('aria-pressed',!filters.runtime);$('runtime-tab').setAttribute('aria-pressed',!!filters.runtime);
    $('reset').hidden=!Object.keys(filters).length;
    const parts=Object.entries(filters).map(([k,v])=>k==='bucket'?fmt(v)+' UTC':k==='runtime'?'Runtime across releases':k==='flowRun'?'Selected flow':v);
    $('filter-text').textContent=parts.join(' / ');$('matched').textContent=d.feed.length+' of '+d.matched+' entries';
    box.replaceChildren(...d.feed.map(e=>{
      const b=button('','event',e.action+' · '+fmt(e.ingested),()=>{
        picked=e.id;box.querySelectorAll('button').forEach(n=>n.setAttribute('aria-pressed',n===b));details(e);
      });b.dataset.control=e.id;b.setAttribute('aria-pressed',selection===e);tone(b,e.level);b.append(element('time',fmt(e.ingested)),element('small',e.service),element('span',e.action));
      if(e.seq>d.baseline)flash(b);return b;
    }));
    if(!d.feed.length)box.append(element('p','No matching entries in this window.','empty'));
    box.scrollTop=pos;details(selection);
  }
  function selectRuns(d) {
    const select=$('release'),choice=select.value;
    const key=d.runs.map(r=>r.run).join(',');
    if(key===select.dataset.key)return;
    select.replaceChildren(new Option('All releases',''),...d.runs.map(r=>new Option(r.tag||r.run.slice(0,12),r.run)));
    if(choice && !d.runs.some(r=>r.run===choice))select.add(new Option(choice.slice(0,12),choice));
    select.value=choice;select.dataset.key=key;
  }
  async function poll(){
    clearTimeout(timer);const seq=++version;
    const params=new URLSearchParams({minutes:$('window').value,run:$('release').value,cursor:String(cursor),...filters});
    try{
      const res=await fetch('/api/log-analytics?'+params,{cache:'no-store'});
      if(!res.ok)throw Error('Archive unavailable');
      const d=await res.json();if(seq!==version)return;
      const online=d.health.state==='Polling',n=sum(d.arrivals);
      $('beacon').textContent=online?'LIVE INGESTION':d.health.state.toUpperCase();
      $('beacon').classList.toggle('online',online);
      $('log-origin').textContent=[d.health.group,d.health.region,d.health.reason].filter(Boolean).join('  /  ');
      if(n){clearTimeout(deltaTimer);$('delta').textContent='+'+n+' new '+(n===1?'entry':'entries');deltaTimer=setTimeout(()=>$('delta').textContent='Waiting for entries',8000);}
      else if(cursor===-1)$('delta').textContent='Waiting for entries';
      selectRuns(d);kpis(d);
      const key=JSON.stringify([d.cursor,d.services,d.rate,d.buckets,d.flow.ECR?.id,d.flow.CodePipeline?.id,d.flow.EC2?.id,d.feed.map(e=>e.id),d.matched,filters]);
      if(key!==rendered){
        const focus=document.activeElement?.dataset.control;
        volume(d);ranking(d);diagram(d);distribution(d);feed(d);
        if(focus)Array.from(document.querySelectorAll('[data-control]')).find(b=>b.dataset.control===focus)?.focus({preventScroll:true});
        rendered=key;
      }
      last=d;cursor=d.cursor;
    }catch(e){if(seq===version){$('beacon').textContent='DISCONNECTED';$('beacon').classList.remove('online');$('log-origin').textContent='Local archive unavailable · retrying';}}
    finally{if(seq===version)timer=setTimeout(poll,2000);}
  }
  function scope(){filters={};picked='';last=null;rendered='';cursor=-1;clearTimeout(deltaTimer);poll();}
  $('release').onchange=scope;$('window').onchange=scope;
  $('reset').onclick=()=>queryFilter({});$('services-tab').onclick=()=>queryFilter({});$('runtime-tab').onclick=()=>queryFilter({runtime:true});
  poll();
})();
