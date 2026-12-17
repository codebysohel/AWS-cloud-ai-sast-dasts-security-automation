function startRuleView(root,inline){
  'use strict';
  const get=id=>root.getElementById(id), svgNS='http://www.w3.org/2000/svg';
  const svg=(tag,attrs={},content)=>{const el=document.createElementNS(svgNS,tag);for(const [k,v] of Object.entries(attrs))el.setAttribute(k,v);if(content!==undefined)el.textContent=content;return el;};
  const html=(tag,content)=>{const el=document.createElement(tag);el.textContent=content;return el;};
  const color=status=>['TRIGGERED','DENIED','FAILED','ERROR'].includes(status)?'hit':['PASSED','ACCEPTED','OBSERVED'].includes(status)?'pass':'';
  let follow=inline,live=window.currentRuleTopology||{},contextKey='',lastRequest='',run=null,chosen='',index=0,stepper,signature='',requested=0;
  function stop(){clearInterval(stepper);stepper=null;}
  function select(i){index=i;paint(false);}
  function paint(move){
    if(!run)return;
    const graph=get('graph'),list=get('events');
    graph.replaceChildren();list.replaceChildren();
    const lines=Math.ceil(run.rules.length/3);graph.setAttribute('viewBox','0 0 500 '+(125*lines));const pts=run.rules.map((_,i)=>[85+165*(Math.floor(i/3)%2?2-i%3:i%3),65+125*Math.floor(i/3)]);
    run.rules.forEach((r,i)=>{
      if(!i)return;
      const [x,y]=pts[i-1],[u,v]=pts[i];
      const d='M'+x+' '+y+' L'+u+' '+v;
      graph.append(svg('path',{d,class:'edge'}));
      if(move&&index===i){
        const packet=svg('circle',{r:4,class:'packet'}),motion=svg('animateMotion',{path:d,dur:'.65s',fill:'freeze'});
        packet.append(motion);graph.append(packet);motion.beginElement();
      }
    });
    run.rules.forEach((r,i)=>{
      const [x,y]=pts[i],css=color(r.status);
      const g=svg('g',{transform:'translate('+x+','+y+')',class:'unit '+css+(index===i?' selected':'')+(index===i&&move?' flash':''),role:'button',tabindex:'0','aria-label':r.rule+' '+r.status});
      g.append(svg('title',{},r.rule+' · '+r.status),svg('circle',{r:21}),svg('text',{y:6,class:'glyph'},css==='hit'?'!':css==='pass'?'✓':'·'));
      const words=r.rule.split(' '),mid=r.rule.length>20?Math.ceil(words.length/2):words.length;
      g.append(svg('text',{y:40},words.slice(0,mid).join(' ')),svg('text',{y:54},words.slice(mid).join(' ')));
      g.onclick=()=>{stop();select(i);};g.onkeydown=e=>{if([' ','Enter'].includes(e.key)){e.preventDefault();g.onclick();}};graph.append(g);
      if(get('trigger').checked&&css!=='hit')return;
      const button=html('button','');button.className='item '+css;button.setAttribute('aria-pressed',String(index===i));
      const chip=html('span',r.status);chip.className='chip';const mirror=run.cloudRules?.[r.rule];const aws=html('span',mirror?'AWS · '+mirror.status:run.cloudUnavailable?'AWS · unavailable':'AWS · awaiting');aws.className='chip';aws.title=mirror?'CloudWatch readback · '+new Date(mirror.time).toISOString():'No matching event in the local CloudWatch archive yet';chip.textContent='Local · '+r.status;button.style.display='grid';button.style.gridTemplateColumns='minmax(0,1fr) auto auto';button.append(html('strong',r.rule),chip,aws);button.onclick=g.onclick;list.append(button);
    });
    if(!list.children.length)list.append(html('p','No recorded findings or failures for this run.'));
    const r=run.rules[index];get('detail').className='detail '+color(r.status);get('detail').replaceChildren(html('strong',r.rule+' · '+r.status),html('p',r.detail));
    get('status').textContent=run.kind+' · '+run.state;
    get('meta').textContent=(run.id?'Run '+run.id:'Awaiting run')+(run.digest?' · '+run.digest:'')+(run.path?' · '+run.path:'');
    const matches=get('matches');matches.replaceChildren();
    if(run.findings.length){
      const table=document.createElement('table'),header=table.createTHead().insertRow();['CVE','Package','Version','Severity','Fixed in'].forEach(h=>header.append(html('th',h)));
      const body=table.createTBody();for(const v of run.findings){const row=body.insertRow();[v.id,v.package,v.version,v.severity,v.fix_version].forEach(a=>row.append(html('td',a||'—')));}
      matches.append(table);
    }else matches.append(html('p',run.kind==='HARBOR'?'No vulnerability matches recorded for this run.':'This run has no Trivy report.'));
    const c=run.receipt;get('cloud').textContent=run.kind==='SCANNED'?Object.keys(run.cloudRules||{}).length+' rules read back from CloudWatch for this release':c?c.events+' events accepted · '+c.region+' · '+c.group+' / '+c.stream+' · AWS request '+c.requestId:(run.kind==='Quarantine'?'Local quarantine evidence.':'Awaiting a CloudWatch delivery receipt.');
  }
  async function refresh(){
    const seq=++requested;
    const context=live;
    const registry=['harbor','ecr','scanned'].includes(context.route);
    const wanted=inline&&follow?(registry?context.id:''):chosen;
    if(inline&&!follow&&get('follow'))get('follow').checked=false;
    try{
      const res=await fetch('/api/rule-evidence?run='+encodeURIComponent(wanted||''),{cache:'no-store'});
      if(!res.ok)throw Error('Rule evidence unavailable ('+res.status+')');
      const d=await res.json();if(seq!==requested)return;
      let active=d.selected;
      if(inline&&follow){
        const project=(rule,status,detail)=>({rule,status,detail});
        if(!context.id){
          active={id:'',kind:context.route||'Quarantine',state:'Waiting',rules:[project('Run evidence','WAITING','Waiting for a run in the selected route.')],findings:[]};
        }else if(!registry){
          const map=[['Library change','FILE_TAMPER'],['Runtime health','APP_HEALTH'],['Network guard','NETWORK_BLOCKED'],['Integrity gate','HASH_MISMATCH']];
          active={id:context.id,kind:'Quarantine',state:context.state,findings:[],rules:map.map(([name,category])=>{
            const hit=(context.events||[]).find(e=>e.category===category);
            return project(name,hit?(category==='APP_HEALTH'?'PASSED':'TRIGGERED'):'NO RESULT',hit?hit.message:'Awaiting observation');
          })};
        }else{
          if(active?.id!==context.id)active=null;
          if(!active || (context.route!=='scanned'&&!['harbor','ecr','ec2'].includes(context.node))){
            const built=(context.events||[]).some(e=>e.message==='Image built');
            active={id:context.id,kind:context.route.toUpperCase(),state:context.state,rules:[
              project('Docker build',built?'PASSED':context.node==='build'?'RUNNING':'WAITING',built?'Image build recorded':'Waiting for completed build'),
              project('Registry rules','WAITING','Awaiting registry evidence')],findings:[]};
          }
        }
      }
      if(!active)throw Error('No evidence available for this run');
      const selectBox=get('run'),options=d.runs.map(r=>r.id).join(',');
      if(selectBox.dataset.options!==options){selectBox.replaceChildren(...d.runs.map(r=>new Option(r.label,r.id)));selectBox.dataset.options=options;}
      selectBox.value=active.id;selectBox.disabled=inline&&follow;
      get('policy').textContent=Object.entries(d.policy).map(([k,v])=>k+' = '+v).join(' · ');get('gate').textContent=d.gate;
      const next=JSON.stringify(active);
      if(signature!==next){
        const previous=run,changed=previous?.id===active.id?active.rules.findIndex((r,i)=>r.status!==previous.rules[i]?.status):-1;
        if(!previous||previous.id!==active.id){stop();index=Math.max(0,active.rules.findIndex(r=>color(r.status)==='hit'));}
        if(changed>=0){stop();index=changed;}
        signature=next;run=active;paint(changed>=0);
      }
    }catch(e){if(seq===requested)get('status').textContent=e.message;}
  }
  get('run').onchange=e=>{chosen=e.target.value;stop();refresh();};
  get('trigger').onchange=()=>paint(false);
  get('replay').onclick=()=>{if(!run)return;stop();index=0;paint(true);stepper=setInterval(()=>{if(index+1>=run.rules.length){stop();return;}index++;paint(true);},850);};
  if(inline){
    get('follow').onchange=e=>{follow=e.target.checked;chosen=get('run').value;stop();refresh();};
    window.addEventListener('rule-topology',e=>{
      const next=e.detail||{};
      const key=[next.id,next.route,next.node,next.activeStage,next.state,next.events?.length].join('|');
      if(key===contextKey)return;
      if(live.id!==next.id&&next.state==='RUNNING'){follow=true;get('follow').checked=true;}
      contextKey=key;live=next;
      if(follow)refresh();
    });
  }
  refresh();setInterval(()=>{if(!inline||!document.getElementById('attack-content').hidden)refresh();},1800);
}
(async function mount(){
  const host=document.getElementById('inline-rules');
  if(!host){if(document.getElementById('graph'))startRuleView(document,false);return;}
  try{
    const res=await fetch('/rule-set-triggered',{cache:'no-store'});
    if(!res.ok)throw Error('Rule view unavailable');
    const template=new DOMParser().parseFromString(await res.text(),'text/html');
    const root=host.attachShadow({mode:'open'});
    const style=template.querySelector('style'),main=template.querySelector('main');
    const title=main.querySelector('h1');
    title.textContent='Rule Set Triggered';
    title.nextElementSibling.textContent='Live decisions for the image shown in the topology.';
    const input=document.createElement('input');input.type='checkbox';input.id='follow';input.checked=true;
    const label=document.createElement('label');label.append(input,' Follow topology');
    main.querySelector('.toolbar').prepend(label);
    main.querySelector('h2').parentElement.querySelector('.hint').remove();
    const extra=document.createElement('details');extra.append(document.createElement('summary'));extra.firstChild.textContent='Scan results, policy and delivery receipt';
    const split=main.querySelector('.split');
    while(split.nextElementSibling)extra.append(split.nextElementSibling);
    main.append(extra);
    style.append(document.createTextNode(`
      :host{display:block;font:13px/1.4 system-ui;color:#203248}main{padding:14px 16px}h1{font-size:18px;letter-spacing:0}
      .toolbar{padding:7px 0;margin:6px 0;border:0;gap:6px}.toolbar select{max-width:52%;min-width:0}
      .toolbar button,.toolbar select{font-size:12px}.split{display:block}.split .box{padding:4px 0;border:0}
      .split h2{font-size:14px}.map{min-height:0;margin:2px 0}.map svg{height:clamp(160px,15vw,225px)}
      .events{gap:3px}.item{padding:4px 7px}.detail{min-height:0;padding:6px 9px}
      details{padding:7px;margin:7px 0}#meta{font-size:11px}.toolbar label{white-space:nowrap}
      table{font-size:12px}.box{min-width:0}td{overflow-wrap:anywhere}
    `));
    root.append(style,main);startRuleView(root,true);
  }catch(err){host.textContent=err.message;}
})();

