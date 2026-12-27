/* Provision page. Uses the page's own helpers: $, el, api, say, go, TITLES */
(()=>{
TITLES.provision='Provision';
const V=$('#v-provision');let P=null,plan=null,timer=null,kind='vlan-add';
const post=async(p,b)=>{const r=await fetch(p,{method:'POST',headers:{'X-Lab':'1'},body:JSON.stringify(b)});if(r.status===401){showLogin();throw new Error('login')}return r.json()};
const vl=()=>(P.show.vlans||[]).map(v=>[String(v.id),v.id+' '+v.name]);
const leaves=()=>(P.show.switches||[]).map(s=>[s.name,s.name]);
const ztp=()=>(P.show.switches||[]).filter(s=>s.ztp).map(s=>[s.name,s.name]);
const nextLeaf=()=>{const n=(P.show.switches||[]).map(s=>+s.name.replace('leaf',''));return [3,4].filter(i=>!n.includes(i)).map(i=>['leaf'+i,'leaf'+i])};
const freePorts=sw=>{const s=(P.show.switches||[]).find(x=>x.name===sw);const b=s?s.busy:{};return [...Array(12)].map((_,i)=>'Ethernet'+(i+1)).filter(p=>!(p in b)).map(p=>[p,p])};
const subnets=()=>(P.show.vlans||[]).flatMap(v=>(v.more_gateways||[]).map(g=>[v.id+'|'+g,g+' on VLAN '+v.id]));
const nextVlan=()=>{const ids=(P.show.vlans||[]).map(v=>v.id);let i=120;while(ids.includes(i))i+=10;return i};
/* each form: title, one line of help, fields [key,label,type,default or list,placeholder] */
const F={
'vlan-add':['Add a VLAN','With a gateway it becomes a subnet that hosts can use at once. Without one it only carries traffic between switches.',()=>[['vlan','VLAN number','text',nextVlan()],['name','Name','text','','CAMERAS'],['gateway','Gateway (optional)','text','','10.10.20.1/24']]],
'vlan-del':['Remove a VLAN','Refused while a port still uses it.',()=>[['vlan','VLAN','list',vl()]]],
'subnet-add':['Add a subnet','Gives a VLAN its gateway, or a second one.',()=>[['vlan','VLAN','list',vl()],['gateway','Gateway','text','','10.10.21.1/24']]],
'subnet-del':['Remove a second subnet','The first subnet of a VLAN goes away with the VLAN.',()=>[['pair','Subnet','list',subnets()]]],
'port-set':['Give a port to a VLAN','For a camera, a server or an access point on a free switch port.',()=>[['switch','Switch','list',leaves()],['port','Port','list',freePorts((leaves()[0]||[''])[0])],['vlan','VLAN','list',vl()],['name','Name of the device','text','','cam1']]],
'port-clear':['Free a port','',()=>[['name','Port','list',(P.show.ports||[]).filter(p=>!p.fixed).map(p=>[p.name,p.name+', '+p.switch+' '+p.port])]]],
'switch-add':['Add a switch','It starts empty, asks for its own config and joins by itself. Needs about 2 GB of free memory.',()=>[['switch','Switch','list',nextLeaf()]]],
'switch-del':['Remove a switch','Only switches that joined this way.',()=>[['switch','Switch','list',ztp()]]],
'rule-add':['Add a firewall rule','A block goes above the other rules. An allow goes below them. Everything without a rule is blocked, and so is a host without a security tag.',()=>[['action','Action','list',[['allow','Allow'],['deny','Block']]],['name','Name','text','','cam-ntp'],['src','From (empty = anywhere)','text','','10.10.20.0/24'],['dst','To (empty = anywhere)','text','','198.51.100.2'],['proto','Protocol','list',[['tcp','TCP'],['udp','UDP'],['icmp','Ping'],['any','Any']]],['dport','Port (empty = all)','text','','443']]],
'rule-del':['Remove a firewall rule','',()=>[['name','Rule','list',(P.rules||[]).map(n=>[n,n])]]]};
const G=[['Network',['vlan-add','subnet-add','port-set','vlan-del','subnet-del','port-clear']],['Switches',['switch-add','switch-del']],['Firewall',['rule-add','rule-del']]];
const chip={done:'ok',running:'acc','rolled back':'warn','taken back':'',failed:'bad','needs you':'bad',stale:'warn'};
function field(f){const[k,l,t,d,ph]=f;let i;
 if(t==='list'){i=el('select',{id:'pv_'+k});i.append(...d.map(([v,x])=>el('option',{value:v,text:x})));if(!d.length)i.append(el('option',{value:'',text:'nothing to choose'}))}
 else i=el('input',{id:'pv_'+k,value:String(d??''),placeholder:ph||'',autocomplete:'off'});
 i.style.width='100%';if(k==='switch'&&kind==='port-set')i.onchange=()=>$('#pv_port').replaceChildren(...freePorts(i.value).map(([v,x])=>el('option',{value:v,text:x})));
 return el('label',{class:'mut sm',style:'display:block'},l,el('div',{style:'margin-top:4px'},i))}
function diffBox(t){const b=el('div',{style:'max-height:340px;overflow:auto;background:rgba(0,0,0,.28);border-radius:12px;padding:10px;font:12px ui-monospace,Menlo,monospace;white-space:pre;margin-top:10px'});
 for(const l of t.split('\n'))b.append(el('div',{text:l||' ',class:/^\s*\+(?!\+\+)/.test(l)?'ok':/^\s*-(?!--)/.test(l)?'bad':'mut'}));return b}
function draw(){
 if(!P)return V.replaceChildren(el('div',{class:'card glass mut',text:'Loading'}));
 if(!P.show.ok)return V.replaceChildren(el('div',{class:'card glass'},el('h2',{text:'Provision'}),el('div',{class:'bad',text:P.show.error||'Not ready'})));
 const nav=el('div',{style:'display:flex;flex-direction:column;gap:6px'});
 for(const[g,ks]of G){nav.append(el('h3',{text:g,style:'margin:8px 0 2px'}));for(const k of ks)nav.append(el('button',{class:'b'+(k===kind?' p':''),text:F[k][0],style:'text-align:left',onclick:()=>{kind=k;plan=null;draw()}}))}
 const f=F[kind],fs=f[2]();
 const form=el('div',{class:'card glass'},el('h2',{text:f[0]}),el('div',{class:'mut',text:f[1],style:'margin-bottom:12px'}));
 if(!P.may)form.append(el('div',{class:'warn',style:'margin-bottom:10px',text:P.user?'You can look, but '+P.user+' is not on the list of people who may change the lab.':'Sign in to change something.'}));
 if(kind==='switch-add'&&!P.ready.patch)form.append(el('div',{class:'warn',style:'margin-bottom:10px',text:'The spine ports for new switches are not cabled yet. That needs one planned restart of both spines: ./ztp.sh prep'}));
 form.append(el('div',{style:'display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px'},fs.map(field)));
 const go1=el('button',{class:'b p',text:'Show me what changes',disabled:!P.may,onclick:async()=>{const b={kind};for(const x of fs)b[x[0]]=$('#pv_'+x[0]).value.trim();
  if(b.pair){const[v,g]=b.pair.split('|');b.vlan=v;b.subnet=g}
  go1.disabled=true;go1.textContent='Building the preview';out.replaceChildren();
  try{const r=await post('/api/prov/plan',b);if(r.ok){plan=r;drawPlan()}else{plan=null;out.replaceChildren(el('div',{class:'bad',style:'margin-top:12px',text:r.error}))}}catch(e){}
  go1.disabled=false;go1.textContent='Show me what changes'}});
 const out=el('div');form.append(el('div',{class:'row'},go1,el('span',{class:'mut sm',text:'Nothing changes until you confirm.'})),out);
 function drawPlan(){out.replaceChildren(el('h3',{text:plan.summary+(plan.hosts?', on '+plan.hosts:'')}),diffBox(plan.diff),
  el('div',{class:'row'},el('button',{class:'b p',text:'Do it',onclick:async()=>{const r=await post('/api/prov/apply',{id:plan.id});if(r.ok){watch(plan.id)}else say(r.error,true)}}),el('button',{class:'b',text:'Cancel',onclick:()=>{plan=null;draw()}}),
  el('span',{class:'mut sm',text:'It tests the lab before and after. If a test fails, it goes back by itself.'})))}
 if(plan)drawPlan();
 const hist=el('div',{class:'card glass',style:'grid-column:1/-1'},el('h2',{text:'Changes'}));
 if(!P.changes.length)hist.append(el('div',{class:'mut',text:'None yet.'}));
 else hist.append(el('table',null,el('thead',null,el('tr',null,['When','What','Who','Result',''].map(x=>el('th',{text:x})))),el('tbody',null,P.changes.map((c,i)=>el('tr',null,el('td',{class:'mut',text:c.t}),el('td',{text:c.summary}),el('td',{text:c.applied_by||c.who||''}),
  el('td',null,el('span',{class:'chip '+(chip[c.state]??''),text:c.state}),c.error?el('div',{class:'mut sm',text:c.error}):''),
  el('td',null,c.state==='done'&&P.may?el('button',{class:'b',text:'Take back',onclick:async e=>{if(e.target.dataset.sure!=='1'){e.target.dataset.sure='1';e.target.textContent='Sure?';return}const r=await post('/api/prov/rollback',{id:c.id});if(r.ok)watch(c.id);else say(r.error,true)}}):'')))))) ;
 V.replaceChildren(el('div',{id:'pv_run'}),el('div',{class:'grid',style:'grid-template-columns:repeat(auto-fit,minmax(230px,1fr))'},el('div',{class:'card glass'},el('h2',{text:'What do you want to do?'}),nav),Object.assign(form,{style:'grid-column:span 2;min-width:0'}),hist))}
async function load(){try{const r=await fetch('/api/prov');if(r.status===401)return showLogin();P=await r.json()}catch(e){return}
 const typing=V.contains(document.activeElement)&&/INPUT|SELECT/.test(document.activeElement.tagName);if(!typing&&!plan)draw();if(P.running&&P.running!=='another'&&!timer)watch(P.running)}
async function watch(id){clearInterval(timer);plan=null;const tick=async()=>{let s;try{s=await(await fetch('/api/prov/change/'+id)).json()}catch(e){return}
 const box=$('#pv_run');if(!box)return;const run=s.state==='running'||s.state==='planned'||s.alive;
 box.replaceChildren(el('div',{class:'card glass',style:'margin-bottom:16px'},el('h2',null,el('i',{class:'dot '+(run?'warn':s.state==='done'||s.state==='taken back'?'ok':'bad')}),s.summary||id),
  (s.steps||[]).map((x,i,a)=>el('div',{class:i===a.length-1&&run?'':'mut',text:(i===a.length-1&&run?'… ':'')+x})),s.error?el('div',{class:'bad',style:'margin-top:8px',text:s.error}):''));
 if(!run){clearInterval(timer);timer=null;const b=box.firstChild;await load();draw();$('#pv_run').replaceChildren(b)}};
 draw();await tick();timer=setInterval(tick,2000)}
const go0=go;go=v=>{go0(v);if(v==='provision')load()};
draw()})();
