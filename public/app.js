const $=id=>document.getElementById(id), say=t=>$('msg').textContent=t, sleep=ms=>new Promise(r=>setTimeout(r,ms));
let chunk, uploading=false;
async function api(url,method='GET',data){
 const r=await fetch(url,{method,headers:{'X-App':'1'},body:data&&JSON.stringify(data)});
 const j=await r.json();if(!r.ok)throw Object.assign(Error(j.error),{status:r.status});return j;}
// Retries network errors, 429 and 5xx. All these requests are safe to repeat.
async function retry(fn){for(let n=0;;n++){
 try{return await fn()}catch(e){
  if(e.status&&e.status<500&&e.status!==429||n>=8)throw e;
  say(`Connection problem. Retrying (${n+1} of 8)…`);
  while(!navigator.onLine)await sleep(1000);
  await sleep(Math.min(30000,1000*2**n)+Math.random()*500);}}}
function put(url,blob,progress){return new Promise((ok,no)=>{
 const x=new XMLHttpRequest();x.open('PUT',url);x.setRequestHeader('X-App','1');x.timeout=240000;
 x.upload.onprogress=e=>progress(e.loaded);
 x.onload=()=>{if(x.status===200)return ok();progress(0);no(Object.assign(Error('Upload failed ('+x.status+')'),{status:x.status}))};
 x.onerror=x.ontimeout=()=>{progress(0);no(Error('Network error'))};x.send(blob);});}
async function upload(file){
 if(!crypto.subtle)throw Error('Uploading needs HTTPS or localhost.');
 if(file.size>500*1024*1024||!file.size)throw Error('Choose a file between 1 byte and 500 MB.');
 const part=i=>file.slice(i*chunk,(i+1)*chunk), n=Math.ceil(file.size/chunk), hashes=[], bar=$('bar');
 bar.hidden=false;
 for(let i=0;i<n;i++){say('Checking file…');bar.value=(i+1)/n;
  const h=await crypto.subtle.digest('SHA-256',await part(i).arrayBuffer());
  hashes.push([...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,'0')).join(''));}
 const f=await retry(()=>api('/api/uploads','POST',{name:file.name,size:file.size,hashes}));
 if(f.status==='ready')return say(f.revoked||f.expires<Date.now()?'Already uploaded. Use “New code” below.':'Already uploaded. Code: '+f.code);
 const have=new Set(f.received), sent=hashes.map((_,i)=>have.has(i)?part(i).size:0);
 const show=()=>{const v=sent.reduce((a,b)=>a+b,0)/file.size;bar.value=v;say(`Uploading ${Math.floor(v*100)}%`)};show();
 const todo=[...hashes.keys()].filter(i=>!have.has(i));
 await Promise.all([0,1,2].map(async()=>{for(let i;(i=todo.shift())!==undefined;)
  await retry(()=>put(`/api/uploads/${f.id}/parts/${i}`,part(i),v=>{sent[i]=v;show()}));}));
 say('Verifying…');
 const done=await retry(()=>api(`/api/uploads/${f.id}/complete`,'POST',{hours:+$('hours').value}));
 say('Uploaded. Share this code: '+done.code);}
function el(tag,text,click){const e=document.createElement(tag);e.textContent=text;if(click)e.onclick=()=>act(click);return e;}
async function act(fn){try{await fn()}catch(e){say(e.message)}}
async function refresh(){
 const me=await api('/api/me');chunk=me.chunkSize;$('login').hidden=true;$('app').hidden=false;
 const {files,events}=await api('/api/files');
 $('files').replaceChildren(...files.map(f=>{
  const live=f.status==='ready'&&!f.revoked&&f.expires>Date.now();
  const li=el('li',`${f.name} (${(f.size/1048576).toFixed(1)} MB): `+(f.status!=='ready'?'unfinished, choose the same file to resume ':
   live?`code ${f.code}, expires ${new Date(f.expires).toLocaleString()} `:f.revoked?'revoked ':'expired '));
  const change=(path,method,data)=>async()=>{await api(`/api/files/${f.id}${path}`,method,data);await refresh()};
  if(live)li.append(el('button','Revoke',change('/revoke','POST')));
  if(f.status==='ready')li.append(el('button','New code',change('/renew','POST',{hours:+$('hours').value})));
  li.append(el('button','Delete',async()=>{if(confirm('Delete this file?'))await change('','DELETE')()}));return li;}));
 $('events').replaceChildren(...events.map(e=>el('li',`${new Date(e.at).toLocaleString()}: ${e.name}, ${e.action}`)));}
$('login').onsubmit=e=>{e.preventDefault();act(async()=>{
 await api('/api/'+(e.submitter?.value||'login'),'POST',Object.fromEntries(new FormData(e.target)));e.target.reset();say('');await refresh();});};
$('logout').onclick=()=>act(async()=>{await api('/api/logout','POST');location.reload()});
$('up').onclick=()=>act(async()=>{const file=$('file').files[0];if(uploading||!file)return;
 uploading=true;$('up').disabled=true;
 try{await upload(file)}finally{uploading=false;$('up').disabled=false;$('bar').hidden=true;await refresh().catch(()=>{})}});
onbeforeunload=e=>{if(uploading)e.preventDefault()};
$('get').onsubmit=e=>{e.preventDefault();$('found').textContent='';act(async()=>{
 const c=$('code').value.trim().replace(/\W/g,''), f=await api('/api/share/'+c);say('');
 const a=el('a',`Download ${f.name} (${(f.size/1048576).toFixed(1)} MB)`);a.href='/d/'+c;
 $('found').replaceChildren(a,el('p','SHA-256: '+f.sha256));});};
refresh().catch(()=>{});
