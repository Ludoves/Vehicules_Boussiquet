// Serveur autonome, sans dépendance : Node.js 18+ suffit.  Lancer : node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const DIR=process.env.DATA_DIR||__dirname,DB=path.join(DIR,'data.json'),CF=path.join(DIR,'config.json'),PORT=process.env.PORT||3000;
const rnd=n=>crypto.randomBytes(12).toString('base64url').replace(/[-_]/g,'x').slice(0,n);
let cfg={};try{cfg=JSON.parse(fs.readFileSync(CF))}catch{}
cfg.teamCode=process.env.TEAM_CODE||cfg.teamCode||rnd(8);
cfg.adminCode=process.env.ADMIN_CODE||cfg.adminCode||rnd(10);
cfg.secret=cfg.secret||crypto.randomBytes(32).toString('hex');
fs.writeFileSync(CF,JSON.stringify(cfg,null,1));
const C=['vehicles','staff','bookings','issues','maintenance'],ADMIN_ONLY=['vehicles','staff','maintenance'];
let db={};try{db=JSON.parse(fs.readFileSync(DB))}catch{}
C.forEach(c=>db[c]=db[c]||{});
const save=()=>{fs.writeFileSync(DB+'.tmp',JSON.stringify(db));fs.renameSync(DB+'.tmp',DB)};
const mac=s=>crypto.createHmac('sha256',cfg.secret).update(s).digest('base64url');
const token=role=>{const p=role+'.'+(Date.now()+90*864e5);return p+'.'+mac(p)};
const check=t=>{const a=(t||'').split('.');if(a.length!==3||mac(a[0]+'.'+a[1])!==a[2]||+a[1]<Date.now())return null;return a[0]};
const fails={};
const send=(r,c,o)=>{r.writeHead(c,{'Content-Type':'application/json'});r.end(JSON.stringify(o||{}))};
const STATIC={'/':['index.html','text/html; charset=utf-8'],'/manifest.json':['manifest.json','application/json'],'/icon.svg':['icon.svg','image/svg+xml'],'/icon-192.png':['icon-192.png','image/png'],'/icon-512.png':['icon-512.png','image/png'],'/apple-touch-icon.png':['apple-touch-icon.png','image/png']};
http.createServer((q,r)=>{
  const u=new URL(q.url,'http://x'),p=u.pathname;
  if(!p.startsWith('/api/')){const f=STATIC[p];if(!f){r.writeHead(404);return r.end()}
    return fs.readFile(path.join(__dirname,f[0]),(e,d)=>{r.writeHead(e?404:200,{'Content-Type':f[1]});r.end(d)})}
  let body='';q.on('data',d=>{body+=d;if(body.length>2e5)q.destroy()});
  q.on('end',()=>{let b={};try{b=body?JSON.parse(body):{}}catch{return send(r,400)}
    const ip=q.socket.remoteAddress,parts=p.split('/').slice(2);
    if(parts[0]==='login'&&q.method==='POST'){
      const f=fails[ip]||{n:0,t:Date.now()};if(Date.now()-f.t>6e5){f.n=0;f.t=Date.now()}
      if(f.n>=10)return send(r,429);
      const c=String(b.code||''),ok=x=>c.length===x.length&&crypto.timingSafeEqual(Buffer.from(c),Buffer.from(x));
      if(ok(cfg.adminCode))return send(r,200,{token:token('admin')});
      if(ok(cfg.teamCode))return send(r,200,{token:token('user')});
      f.n++;fails[ip]=f;return send(r,401)}
    const role=check((q.headers.authorization||'').replace('Bearer ',''));
    if(!role)return send(r,401);
    if(parts[0]==='data'&&q.method==='GET'){const o={role};C.forEach(c=>{if(role==='admin'||!ADMIN_ONLY.includes(c)||c==='vehicles'||c==='staff')o[c]=db[c]});return send(r,200,o)}
    const c=parts[0];if(!C.includes(c))return send(r,404);
    if(ADMIN_ONLY.includes(c)&&role!=='admin')return send(r,403);
    if(q.method==='POST'){const id=String(b.id||'');if(!/^[\w-]{1,40}$/.test(id))return send(r,400);
      if(c==='bookings'){if(!(b.e>b.s))return send(r,400);
        const x=Object.values(db.bookings).find(o=>o.id!==id&&o.v===b.v&&o.s<b.e&&o.e>b.s);if(x)return send(r,409,{error:'conflit'})}
      db[c][id]=b;save();return send(r,200)}
    if(q.method==='DELETE'&&parts[1]){delete db[c][parts[1]];save();return send(r,200)}
    send(r,405)})
}).listen(PORT,()=>console.log(`Application sur http://localhost:${PORT}\nCode équipe (tout le monde) : ${cfg.teamCode}\nCode admin (les 2 personnes, entretiens) : ${cfg.adminCode}`));
