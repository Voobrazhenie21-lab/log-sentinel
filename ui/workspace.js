let current=null,timeMode='alerts',timeHost='',timelinePage=0,descending=false;
let toastTimer;
function message(s){
 $('toast').hidden=false;$('toast').textContent=s;clearTimeout(toastTimer);
 toastTimer=setTimeout(()=>$('toast').hidden=true,3500);
}
async function store(action,data={}){
 if(key){
  const r=await fetch('/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-Local':key},body:JSON.stringify(data)});
  if(!r.ok)throw Error('Storage unavailable');
  return r.json();
 }
 if(action==='prefs'){
  if(data.lang)localStorage.setItem('sentinel-prefs',JSON.stringify(data));
  return JSON.parse(localStorage.getItem('sentinel-prefs')||'{}');
 }
 return new Promise((resolve,reject)=>{
  const req=indexedDB.open('LogSentinel-v2',1);
  req.onupgradeneeded=()=>req.result.createObjectStore('cases',{keyPath:'id'});
  req.onerror=()=>reject(req.error);
  req.onsuccess=()=>{
   const db=req.result,tx=db.transaction('cases','readwrite'),cases=tx.objectStore('cases');
   const op=action==='read'?cases.get(data.id):action==='list'?cases.getAll():action==='save'?cases.put(data):cases.delete(data.id);
   tx.oncomplete=()=>{db.close();resolve(action==='list'?op.result.sort((a,b)=>b.updated-a.updated):op.result)};
   tx.onabort=()=>{db.close();reject(tx.error)};
  };
 });
}
function storageError(){return L('Хранилище недоступно. Проверь свободное место и настройки браузера.','Storage unavailable. Check disk space and browser settings.')}
$('bookmark').onclick=()=>{
 $('caseName').value=current?.name||$('filename').textContent.slice(0,120);
 $('note').value=current?.note||'';
 $('saveError').textContent='';$('copyCase').hidden=!current;
 $('storageNote').textContent=key?L('Отчёт с исходными записями и заметки сохранятся в локальной базе без шифрования.','The report, evidence and notes will be saved unencrypted in the local database.'):L('Отчёт и заметки сохранятся в браузере без шифрования. Очистка данных сайта удалит историю.','The report and notes stay in browser storage without encryption. Clearing site data removes history.');
 $('editor').showModal();
};
async function saveCase(copy){
 const name=$('caseName').value.trim();
 if(!name){$('saveError').textContent=L('Укажи название','Enter a name');return}
 const id=(!copy&&current?.id)||Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-');
 const record={id,name,report,note:$('note').value,updated:Date.now(),count:report.alerts.length};
 try{
  await store('save',record);current=record;fileCount=0;
  $('filename').textContent=name;$('editor').close();message(L('Расследование сохранено','Investigation saved'));
 }catch{$('saveError').textContent=storageError()}
}
$('caseForm').onsubmit=e=>{e.preventDefault();saveCase(false)};
$('copyCase').onclick=()=>saveCase(true);
async function showHistory(){
 const root=$('history');root.replaceChildren();
 try{
  const records=await store('list');
  if(!records.length)root.innerHTML='<div class="card empty">'+L('Здесь появятся сохранённые расследования. Открой отчёт и нажми «Сохранить».','Open a report and select Save to add your first investigation.')+'</div>';
  for(const item of records){
   const row=document.createElement('div');row.className='spread card caseRow';
   row.innerHTML='<div><h2>'+esc(item.name)+'</h2><small>'+esc(new Date(item.updated).toLocaleString(lang))+' · '+signals(item.count)+'</small></div><div class="flex"><button class="btn">'+L('Открыть','Open')+'</button><button class="btn warning">'+L('Удалить','Delete')+'</button></div>';
   row.querySelector('button').onclick=async()=>{
    try{const record=await store('read',{id:item.id});loadReport(record.report,record.name,record)}
    catch{message(storageError())}
   };
   row.querySelector('.warning').onclick=async()=>{
    if(!confirm(L('Удалить расследование «','Delete investigation “')+item.name+L('»?','”?')))return;
    try{await store('delete',{id:item.id});if(current?.id===item.id)current=null;showHistory()}catch{message(storageError())}
   };
   root.append(row);
  }
 }catch{root.textContent=storageError()}
}
const monthNumber=m=>'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ').indexOf(m.toLowerCase())+1;
const two=n=>String(n).padStart(2,'0');
function parseTime(val,year){
 const value=String(val??'').trim();
 let iso=value.replace(/^(\d{4}-\d\d-\d\d) /,'$1T');
 const apache=value.match(/^(\d+)\/(\w+)\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})$/);
 const sys=value.match(/^(\w{3})\s+(\d+) (\d\d:\d\d:\d\d)$/);
 if(apache)iso=apache[3]+'-'+two(monthNumber(apache[2]))+'-'+two(apache[1])+'T'+apache[4]+apache[5];
 if(sys&&year)iso=year+'-'+two(monthNumber(sys[1]))+'-'+two(sys[2])+'T'+sys[3];
 const zoned=/(Z|[+-]\d\d:?\d\d)$/i.test(iso);
 const ms=/^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(iso)?Date.parse(iso+(zoned?'':'Z')):NaN;
 if(!Number.isFinite(ms))return {text:value||'—',ms:null,zone:'?'};
 const stamp=new Date(ms).toISOString();
 return {ms,text:stamp.slice(0,10)+' '+stamp.slice(11,19),zone:sys?'*':zoned?'UTC':'~'};
}
function timelineData(events){
 const source=events?report.timeline:report.alerts;
 const timestamps=source.map(a=>events?a.timestamp:a.timestamp_first);
 const years=new Set(timestamps.map(v=>String(v).match(/(?:^|\/)(\d{4})(?:-|:)/)?.[1]).filter(Boolean));
 const year=years.size===1?[...years][0]:null;
 return source.map((a,i)=>({a,time:parseTime(timestamps[i],year)})).sort((a,b)=>
  a.time.ms==null?(b.time.ms==null?0:1):b.time.ms==null?-1:(a.time.ms-b.time.ms)*(descending?-1:1));
}
function timeline(){
 const root=$('chronology'),events=timeMode==='events',all=timelineData(events);
 const records=all.filter(({a})=>!timeHost||a.host===timeHost);
 root.innerHTML='<div class="toolbar spread"><div class="flex"><select id="timeMode" aria-label="'+L('Источник','Source')+'"><option value="alerts">'+label[1]+'</option>'+(report.timeline?.length?'<option value="events">'+L('Все события','All events')+'</option>':'')+'</select><span class="total">'+records.length+'</span></div><div class="flex"><select id="timeHost" aria-label="'+L('Узел','Host')+'"></select><button class="btn" id="order">'+(descending?L('Сначала новые ↓','Newest first ↓'):L('Сначала ранние ↑','Oldest first ↑'))+'</button></div></div><p class="legendNote"></p><div id="eventList"></div><div class="pages spread"><small id="timeRange"></small><div class="flex"><button class="round" id="previousTime" aria-label="'+L('Назад','Back')+'">'+icon('left')+'</button><button class="round" id="nextTime" aria-label="'+L('Далее','Next')+'">'+icon('right')+'</button></div></div>';
 root.querySelector('.legendNote').textContent=L('UTC — время пересчитано по часовому поясу. ~ — пояс неизвестен. * — год взят из других записей. ? — время без надёжной даты, показано в конце.','UTC marks converted times. ~ means unknown offset. * means year inferred from other entries. ? marks undated entries at the end.');
 $('timeHost').replaceChildren(new Option(L('Все узлы','All hosts'),''),...[...new Set(all.map(({a})=>a.host).filter(Boolean))].map(h=>new Option(h,h)));
 $('timeHost').value=timeHost;$('timeMode').value=timeMode;
 $('timeHost').onchange=e=>{timeHost=e.target.value;timelinePage=0;timeline()};
 $('timeMode').onchange=e=>{timeMode=e.target.value;timeHost='';timelinePage=0;timeline()};
 $('order').onclick=()=>{descending=!descending;timelinePage=0;timeline()};
 const start=timelinePage*25;
 for(const {a,time} of records.slice(start,start+25)){
  const row=document.createElement(events?'div':'button');row.className='eventRow';
  const title=events?[a.event_id,a.action,a.status].filter(Boolean).join(' · '):titleOf(a);
  row.innerHTML='<time>'+esc(time.text)+' <em>'+time.zone+'</em></time><div><strong>'+esc(title)+'</strong><small>'+esc(a.host)+' · '+esc(events?a.source_type:a.rule_id)+'</small></div>'+(events?'':pill(a.severity));
  if(!events)row.onclick=()=>detail(a);
  $('eventList').append(row);
 }
 if(!records.length)$('eventList').innerHTML='<div class="empty">'+L('Нет записей','No records')+'</div>';
 $('timeRange').textContent=records.length?(start+1)+'–'+Math.min(start+25,records.length)+' / '+records.length:'0';
 $('previousTime').disabled=!timelinePage;$('nextTime').disabled=start+25>=records.length;
 $('previousTime').onclick=()=>{timelinePage--;timeline()};$('nextTime').onclick=()=>{timelinePage++;timeline()};
}
const staticLabels=[];
function captureLabels(){
 const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
 while(walker.nextNode()){
  const node=walker.currentNode,ru=node.textContent.trim();
  if(Object.hasOwn(strings,ru))staticLabels.push(()=>node.textContent=L(ru,strings[ru]));
 }
 for(const attr of ['title','aria-label','placeholder']){
  document.querySelectorAll('['+attr+']').forEach(el=>{
   const ru=el.getAttribute(attr);
   if(Object.hasOwn(strings,ru))staticLabels.push(()=>el.setAttribute(attr,L(ru,strings[ru])));
  });
 }
}
function applyTheme(){
 document.documentElement.dataset.theme=theme;
 $('theme').innerHTML=icon(theme==='dark'?'sun':'moon',19);
 $('theme').title=theme==='dark'?L('Светлая тема','Light theme'):L('Тёмная тема','Dark theme');
}
function localize(){
 $('toast').hidden=true;document.documentElement.lang=lang;
 staticLabels.forEach(fn=>fn());$('lang').textContent=L('EN','RU');
 applyTheme();localizeLists();navBar();hints();
 if(report){
  const keep=[view,$('host').value,$('severity').value,$('query').value,page,timeMode,timeHost,timelinePage,descending];
  const count=fileCount;
  loadReport(report,count>1?word(count,'файл','файла','файлов'):$('filename').textContent,current);fileCount=count;
  [view,$('host').value,$('severity').value,$('query').value,page,timeMode,timeHost,timelinePage,descending]=keep;
  render();navigate(view);
 }
}
function remember(){store('prefs',{lang,theme}).catch(()=>message(storageError()))}
$('theme').onclick=()=>{theme=theme==='dark'?'light':'dark';applyTheme();remember()};
$('lang').onclick=()=>{lang=lang==='ru'?'en':'ru';localize();remember()};
async function start(){
 captureLabels();
 try{
  const prefs=await store('prefs');
  if(prefs?.lang==='en')lang='en';
  if(prefs?.theme==='light')theme='light';
 }catch{}
 localize();loadReport(sample,'sample_report.json');
}
