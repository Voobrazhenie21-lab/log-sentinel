function makePDF(){
 const pdf=new window.jspdf.jsPDF({unit:'pt',format:'a4',compress:true,putOnlyUsedFonts:true});
 for(const [style,data] of [['normal','__Regular__'],['bold','__Bold__']]){
  pdf.addFileToVFS(style+'.ttf',data);
  pdf.addFont(style+'.ttf','LS',style);
 }
 const navy='#17213b',gray='#52607b',purple='#624bd3';
 const colors={CRITICAL:'#cf3450',HIGH:'#b85d12',MEDIUM:'#147aba',LOW:'#008b72'};
 pdf.setProperties({title:'Log Sentinel · '+$('filename').textContent,creator:'Log Sentinel 2.0.1'});
 function text(value,x,y,size=10,color=navy,bold=false){
  pdf.setFont('LS',bold?'bold':'normal').setFontSize(size).setTextColor(color);
  pdf.text(String(value),x,y);
 }
 function rule(y){pdf.setDrawColor('#dee3ef').line(40,y,555,y)}
 let y;
 function header(add){
  if(add)pdf.addPage();
  pdf.setFillColor(navy).rect(0,0,596,64,'F');
  pdf.setFillColor(purple).roundedRect(40,18,28,28,6,6,'F');
  pdf.setDrawColor('#ffffff').setLineWidth(1.6).lines([[5,0],[3,-7],[4,13],[3,-6],[5,0]],44,32);
  pdf.setLineWidth(.7);
  text('Log Sentinel',78,38,16,'#ffffff',true);
  text(L('АНАЛИЗ ЖУРНАЛОВ','LOG ANALYSIS'),415,37,10,'#c4bfff',true);y=101;
 }
 function room(h){if(y+h>783)header(true)}
 function paragraph(value,size=10,color=navy,bold=false,width=510,x=40){
  const lines=pdf.setFont('LS',bold?'bold':'normal').setFontSize(size).splitTextToSize(String(value??'—').replace(/\t/g,'  '),width);
  for(const line of lines){room(size*1.45);text(line,x,y,size,color,bold);y+=size*1.45}
 }
 header(false);
 paragraph(L('Отчёт о сигналах','Alert report'),23,navy,true);
 paragraph($('filename').textContent,12,purple,true);
 paragraph(L('Сформирован','Generated')+' · '+new Date().toISOString().slice(0,16).replace('T',' ')+' UTC',10,gray);
 y+=20;room(100);
 [ [L('События','Events'),report.summary.total_events_parsed],[L('Сигналы','Alerts'),report.alerts.length],[L('Узлы с сигналами','Affected hosts'),hosts.length] ].forEach(([name,n],i)=>{
   const x=40+175*i;
   pdf.setFillColor('#f0effb').roundedRect(x,y-9,164,62,6,6,'F');
   text(name,x+12,y+10,10,gray);text(n,x+12,y+36,20,purple,true);
 });
 y+=83;
 for(const [i,s] of Object.keys(levels).entries()){
  text(levels[s][0]+'   '+counts[s],40+132*i,y,10,colors[s],true);
 }
 y+=24;rule(y);y+=28;
 if(current?.note){paragraph(L('Заметки аналитика','Analyst notes'),14,navy,true);paragraph(current.note);y+=16}
 paragraph(L('Хронология сигналов','Alert timeline'),14,navy,true);
 paragraph(L('Исходное время журнала без пересчёта. Год может отсутствовать.','Original timestamps as logged. Some entries have no year.'),9,gray);y+=8;
 const data=timelineData(false).sort((a,b)=>(a.time.ms??Infinity)-(b.time.ms??Infinity));
 for(const {a} of data){
  room(25);text(a.rule_id.slice(0,17),40,y,9,colors[a.severity],true);
  paragraph([a.timestamp_first,a.host].join('   ·   '),10,navy,false,410,139);
  y+=5;
 }
 if(!data.length)paragraph(L('Сигналы отсутствуют.','No alerts.'));
 for(const {a} of data){
  room(195);y+=8;rule(y);y+=22;
  paragraph(levels[a.severity][0]+'   /   '+a.rule_id,10,colors[a.severity],true);
  paragraph(titleOf(a),13,navy,true);
  paragraph([a.host,a.source_ip,a.target_user].filter(Boolean).join('   ·   '),10,gray);
  paragraph([a.timestamp_first,a.timestamp_last].join(' — '),10,gray);
  paragraph(a.mitre_technique,10,purple);
  y+=6;paragraph(a.description);
  if(a.remediation.length){y+=6;room(35);paragraph(L('Рекомендации','Recommendations'),10,navy,true);
   a.remediation.forEach((r,i)=>paragraph((i+1)+'. '+r,10,gray,false,497,54))}
  y+=14;
 }
 const n=pdf.getNumberOfPages();
 for(let i=1;i<=n;i++){
  pdf.setPage(i);rule(797);
  text('Log Sentinel 2.0.1    /    '+L('Для внутреннего использования','Internal use'),40,817,9,gray);
  text(i+' / '+n,500,817,9,gray);
 }
 return pdf;
}
$('pdf').onclick=()=>{
 try{makePDF().save('Log-Sentinel.pdf')}
 catch(e){console.error(e);message(L('Ошибка экспорта PDF','PDF export failed'))}
};
