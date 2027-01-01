const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {pipeline}=require('stream/promises');
const {DatabaseSync}=require('node:sqlite');
const env=process.env, DATA=env.DATA_DIR||path.join(__dirname,'data');
const CHUNK=+env.CHUNK_SIZE||5<<20, MAX=500<<20, QUOTA=2*1024**3, DAY=864e5;
for(const d of ['parts','files'])fs.mkdirSync(path.join(DATA,d),{recursive:true});
const db=new DatabaseSync(path.join(DATA,'app.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT UNIQUE,salt TEXT,hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user INTEGER,expires INTEGER);
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,user INTEGER,name TEXT,size INTEGER,hashes TEXT,digest TEXT,
 status TEXT,code TEXT UNIQUE,expires INTEGER,revoked INTEGER DEFAULT 0,sha TEXT,created INTEGER,
 UNIQUE(user,name,digest));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,user INTEGER,name TEXT,action TEXT,at INTEGER);`);
const q=(s,...a)=>db.prepare(s).get(...a), all=(s,...a)=>db.prepare(s).all(...a), run=(s,...a)=>db.prepare(s).run(...a);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const log=(f,action)=>run('INSERT INTO events(user,name,action,at) VALUES(?,?,?,?)',f.user,f.name,action,Date.now());
const fail=(status,msg)=>{throw Object.assign(Error(msg),{status})};
const send=(res,status,obj,h={})=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store',...h});res.end(JSON.stringify(obj))};
const partDir=id=>path.join(DATA,'parts',id), filePath=id=>path.join(DATA,'files',id);
const partCount=f=>Math.ceil(f.size/CHUNK);
const received=f=>{try{return fs.readdirSync(partDir(f.id)).filter(n=>/^\d+$/.test(n)).map(Number)}catch{return[]}};
const view=f=>({id:f.id,name:f.name,size:f.size,status:f.status,code:f.code,expires:f.expires,revoked:!!f.revoked,
 chunkSize:CHUNK,received:f.status==='pending'?received(f):[]});

const hits=new Map();
function limit(key,max){const now=Date.now();let h=hits.get(key);
 if(!h||h.reset<now)hits.set(key,h={n:0,reset:now+6e4});
 if(++h.n>max)fail(429,'Too many attempts. Wait a minute.');}
async function body(req,max){const out=[];let n=0;
 for await(const c of req){n+=c.length;if(n>max)fail(413,'Request too large');out.push(c)}
 return Buffer.concat(out);}
const json=async req=>{try{return JSON.parse(await body(req,1<<16))||{}}catch(e){if(e.status)throw e;fail(400,'Invalid JSON')}};
const cookie=req=>/(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie||'')?.[1]||'';
const auth=req=>q('SELECT u.id,u.name FROM sessions s JOIN users u ON u.id=s.user WHERE token=? AND expires>?',sha(cookie(req)),Date.now())||fail(401,'Please sign in');
const own=(id,u)=>q('SELECT * FROM files WHERE id=? AND user=?',id,u.id)||fail(404,'File not found');
const newCode=()=>Array.from({length:10},()=>'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[crypto.randomInt(32)]).join('');
const hours=h=>{h=Number(h??24);return h>=1&&h<=168?h*36e5:fail(400,'Expiry must be 1 to 168 hours')};
const shared=code=>q("SELECT * FROM files WHERE code=? AND status='ready' AND revoked=0 AND expires>?",String(code).toUpperCase(),Date.now())||fail(404,'Code is invalid, expired or revoked');
const scrypt=(p,s)=>new Promise((ok,no)=>crypto.scrypt(p,s,32,(e,k)=>e?no(e):ok(k)));

const busy=new Map(); // one assembly per file; duplicate requests share it
async function assemble(f,ttl){
 const n=partCount(f), have=new Set(received(f)), want=JSON.parse(f.hashes);
 if(have.size<n)fail(409,'Upload is missing parts');
 const tmp=filePath(f.id)+'.tmp', whole=crypto.createHash('sha256');
 await pipeline(async function*(){
  for(let i=0;i<n;i++){const p=path.join(partDir(f.id),String(i)), b=await fs.promises.readFile(p);
   if(sha(b)!==want[i]){fs.rmSync(p);fail(409,'A part was corrupted. Retry the upload.')}
   whole.update(b);yield b}
 },fs.createWriteStream(tmp));
 if(!q('SELECT 1 FROM files WHERE id=?',f.id)){fs.rmSync(tmp);fail(404,'Upload was deleted')}
 fs.renameSync(tmp,filePath(f.id));
 run("UPDATE files SET status='ready',code=?,expires=?,sha=? WHERE id=?",newCode(),Date.now()+ttl,whole.digest('hex'),f.id);
 fs.rmSync(partDir(f.id),{recursive:true,force:true});
 log(f,'uploaded');
}
function remove(f,action){
 run('DELETE FROM files WHERE id=?',f.id);
 fs.rmSync(partDir(f.id),{recursive:true,force:true});fs.rmSync(filePath(f.id),{force:true});log(f,action);
}

function download(req,res,f){
 let start=0,end=f.size-1,status=200;const etag=`"${f.sha}"`;
 const m=/^bytes=(\d*)-(\d*)$/.exec(req.headers.range||'');
 if(m&&(m[1]||m[2])&&(!req.headers['if-range']||req.headers['if-range']===etag)){
  if(m[1]){start=+m[1];if(m[2])end=Math.min(+m[2],end)}else start=Math.max(f.size-+m[2],0);
  if(start>end){res.writeHead(416,{'Content-Range':`bytes */${f.size}`});return res.end()}
  status=206;}
 res.writeHead(status,{'Content-Type':'application/octet-stream','Content-Length':end-start+1,'Accept-Ranges':'bytes',ETag:etag,
  'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
  'Content-Disposition':`attachment; filename*=UTF-8''${encodeURIComponent(f.name).replace(/['()*]/g,c=>'%'+c.charCodeAt(0).toString(16))}`,
  ...(status===206&&{'Content-Range':`bytes ${start}-${end}/${f.size}`})});
 if(req.method==='HEAD')return res.end();
 if(start===0)log(f,'download started');
 pipeline(fs.createReadStream(filePath(f.id),{start,end}),res).catch(()=>{});
}

async function route(req,res){
 const url=new URL(req.url,'http://x'), p=url.pathname, m=req.method, ip=req.socket.remoteAddress;
 let r;
 if(m==='GET'&&(p==='/'||p==='/app.js')){
  res.writeHead(200,{'Content-Type':p==='/'?'text/html; charset=utf-8':'text/javascript',
   'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'"});
  return fs.createReadStream(path.join(__dirname,'public',p==='/'?'index.html':'app.js')).pipe(res);}
 if((r=/^\/d\/(\w+)$/.exec(p))&&(m==='GET'||m==='HEAD')){limit('code'+ip,30);return download(req,res,shared(r[1]))}
 if((r=/^\/api\/share\/(\w+)$/.exec(p))&&m==='GET'){limit('code'+ip,30);const f=shared(r[1]);
  return send(res,200,{name:f.name,size:f.size,expires:f.expires,sha256:f.sha})}
 // Custom header blocks cross-site form posts (CSRF).
 if(m!=='GET'&&req.headers['x-app']!=='1')fail(403,'Missing X-App header');
 if((p==='/api/register'||p==='/api/login')&&m==='POST'){
  limit('auth'+ip,20);
  const b=await json(req), name=String(b.name||'').trim().toLowerCase(), pw=String(b.password||'');
  if(!/^[a-z0-9_.@-]{3,64}$/.test(name)||pw.length<8||pw.length>200)fail(400,'Username needs 3+ characters, password 8+');
  let u=q('SELECT * FROM users WHERE name=?',name);
  if(p==='/api/register'){
   const salt=crypto.randomBytes(16).toString('hex'), h=(await scrypt(pw,salt)).toString('hex');
   try{u={id:run('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',name,salt,h).lastInsertRowid}}catch{fail(409,'Username is taken')}
  }else{
   const h=await scrypt(pw,u?.salt||'none');
   if(!u||!crypto.timingSafeEqual(h,Buffer.from(u.hash,'hex')))fail(401,'Wrong username or password');
  }
  const token=crypto.randomBytes(32).toString('hex');
  run('INSERT INTO sessions VALUES(?,?,?)',sha(token),u.id,Date.now()+7*DAY);
  return send(res,200,{name},{'Set-Cookie':`sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${env.COOKIE_SECURE?'; Secure':''}`});
 }
 const u=auth(req);
 if(p==='/api/logout'&&m==='POST'){run('DELETE FROM sessions WHERE token=?',sha(cookie(req)));return send(res,200,{})}
 if(p==='/api/me')return send(res,200,{name:u.name,chunkSize:CHUNK});
 if(p==='/api/files'&&m==='GET')return send(res,200,{files:all('SELECT * FROM files WHERE user=? ORDER BY created DESC',u.id).map(view),
  events:all('SELECT name,action,at FROM events WHERE user=? ORDER BY id DESC LIMIT 100',u.id)});
 if(p==='/api/uploads'&&m==='POST'){
  const b=await json(req), name=String(b.name||''), size=b.size;
  if(!name||name.length>255||!Number.isInteger(size)||size<1||size>MAX)fail(400,'File must be between 1 byte and 500 MB');
  if(!Array.isArray(b.hashes)||b.hashes.length!==Math.ceil(size/CHUNK)||!b.hashes.every(h=>/^[a-f0-9]{64}$/.test(h)))fail(400,'Invalid part hashes');
  const digest=sha(size+':'+b.hashes.join());
  let f=q('SELECT * FROM files WHERE user=? AND name=? AND digest=?',u.id,name,digest);
  if(!f){
   if(q('SELECT COALESCE(SUM(size),0) s FROM files WHERE user=?',u.id).s+size>QUOTA)fail(413,'Storage quota (2 GB) reached. Delete a file.');
   const id=crypto.randomUUID();
   run("INSERT INTO files(id,user,name,size,hashes,digest,status,created) VALUES(?,?,?,?,?,?,'pending',?)",id,u.id,name,size,JSON.stringify(b.hashes),digest,Date.now());
   f=own(id,u);}
  return send(res,200,view(f));
 }
 if((r=/^\/api\/uploads\/([\w-]+)\/parts\/(\d+)$/.exec(p))&&m==='PUT'){
  const f=own(r[1],u), i=+r[2];
  if(i>=partCount(f))fail(400,'No such part');
  if(f.status==='ready'||fs.existsSync(path.join(partDir(f.id),String(i)))){req.resume();return send(res,200,{duplicate:true})}
  const b=await body(req,CHUNK);
  if(sha(b)!==JSON.parse(f.hashes)[i])fail(422,'Checksum mismatch');
  own(f.id,u); // may have been deleted while receiving
  fs.mkdirSync(partDir(f.id),{recursive:true});
  const tmp=path.join(partDir(f.id),`${i}.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp,b);fs.renameSync(tmp,path.join(partDir(f.id),String(i)));
  return send(res,200,{});
 }
 if((r=/^\/api\/uploads\/([\w-]+)\/complete$/.exec(p))&&m==='POST'){
  const ttl=hours((await json(req)).hours);let f=own(r[1],u);
  if(f.status!=='ready'){
   if(!busy.has(f.id))busy.set(f.id,assemble(f,ttl).finally(()=>busy.delete(f.id)));
   await busy.get(f.id);f=own(f.id,u);}
  return send(res,200,view(f));
 }
 if((r=/^\/api\/files\/([\w-]+)(\/revoke|\/renew)?$/.exec(p))){
  const f=own(r[1],u);
  if(m==='DELETE'&&!r[2]){remove(f,'deleted');return send(res,200,{})}
  if(m==='POST'&&r[2]==='/revoke'){if(!f.revoked){run('UPDATE files SET revoked=1 WHERE id=?',f.id);log(f,'access revoked')}return send(res,200,{})}
  if(m==='POST'&&r[2]==='/renew'){
   const ttl=hours((await json(req)).hours);
   if(f.status!=='ready')fail(409,'Upload is not finished');
   run('UPDATE files SET code=?,expires=?,revoked=0 WHERE id=?',newCode(),Date.now()+ttl,f.id);log(f,'new code issued');
   return send(res,200,view(own(f.id,u)));}
 }
 fail(404,'Not found');
}

function sweep(){const now=Date.now();
 for(const f of all("SELECT * FROM files WHERE (status='pending' AND created<?) OR (status='ready' AND expires<?)",now-DAY,now-7*DAY))
  if(!busy.has(f.id))remove(f,'removed by cleanup');
 run('DELETE FROM sessions WHERE expires<?',now);
 for(const [k,h] of hits)if(h.reset<now)hits.delete(k);}
sweep();setInterval(sweep,36e5).unref();

http.createServer((req,res)=>route(req,res).catch(e=>{
 if(!e.status&&e.code!=='ECONNRESET')console.error(e);
 if(res.headersSent||res.destroyed)return res.destroy();
 send(res,e.status||500,{error:e.status?e.message:'Server error'});
})).listen(env.PORT||3000,()=>console.log('http://localhost:'+(env.PORT||3000)));
