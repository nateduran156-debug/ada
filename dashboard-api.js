import http from 'node:http';
import {randomBytes} from 'node:crypto';
export function startDashboard({client,state,save,audit,ids,roles,tagOptions,groupName,user,members,api,approved,loyaltyGroup,roleKey}) {
 const e=process.env, origin=e.DASHBOARD_ORIGIN, base=e.DASHBOARD_API_URL;
 if(!e.PORT || !origin || !base || !e.DISCORD_CLIENT_SECRET){console.log('Dashboard API not configured');return}
 const sessions=new Map(), states=new Map(), tickets=new Map();
 const token=()=>randomBytes(32).toString('hex');
 const owner=id=>id===e.OWNER_ID, founder=id=>owner(id)||state.founders.includes(id);
 async function access(id){if(founder(id)||state.users.includes(id))return true;if(!state.roles.length)return false;try{const g=await client.guilds.fetch(e.GUILD_ID),m=await g.members.fetch(id);return state.roles.some(r=>m.roles.cache.has(r))}catch{return false}}
 const send=(res,status,data)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data))};
 const redirect=(res,url)=>{res.writeHead(302,{Location:url,'Cache-Control':'no-store'});res.end()};
 const callback=base.replace(/\/$/,'')+'/dashboard/callback';
 const clientId=()=>client.application?.id;
 const actor=id=>({user:{id}});
 async function body(req){let s='';for await(const c of req){s+=c;if(s.length>8192)throw Error('Request too large')}return JSON.parse(s||'{}')}
 const canGive=(id,g,p)=>{if(founder(id))return true;if(state.locks.includes(p))return false;const a=state.access[id];return a==='all'?(approved(g,p)||g===loyaltyGroup):Array.isArray(a)&&a.includes(roleKey(g,p))&&(approved(g,p)||g===loyaltyGroup)};
 const server=http.createServer(async(req,res)=>{
  try{
   const url=new URL(req.url,base);
   if(req.headers.origin===origin){res.setHeader('Access-Control-Allow-Origin',origin);res.setHeader('Vary','Origin');res.setHeader('Access-Control-Allow-Headers','Authorization, Content-Type');res.setHeader('Access-Control-Allow-Methods','GET, POST, OPTIONS')}
   if(req.method==='OPTIONS')return send(res,204,{});
   if(url.pathname==='/dashboard/login'&&req.method==='GET'){
    if(!clientId())return send(res,503,{error:'Bot not ready'});
    const s=token();states.set(s,Date.now()+300000);res.setHeader('Set-Cookie','ada_oauth='+s+'; HttpOnly; Secure; SameSite=Lax; Path=/dashboard/callback; Max-Age=300');
    const u=new URL('https://discord.com/oauth2/authorize');u.search=new URLSearchParams({client_id:clientId(),redirect_uri:callback,response_type:'code',scope:'identify',state:s}).toString();return redirect(res,u.toString());
   }
   if(url.pathname==='/dashboard/callback'&&req.method==='GET'){
    const s=url.searchParams.get('state'),expiry=states.get(s);states.delete(s);if(!expiry||expiry<Date.now()||!String(req.headers.cookie||'').split('; ').includes('ada_oauth='+s))return send(res,403,{error:'Invalid login state'});
    const code=url.searchParams.get('code');if(!code)return send(res,400,{error:'Login cancelled'});
    const t=await fetch('https://discord.com/api/v10/oauth2/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:clientId(),client_secret:e.DISCORD_CLIENT_SECRET,grant_type:'authorization_code',code,redirect_uri:callback}),signal:AbortSignal.timeout(15000)});
    if(!t.ok)return send(res,502,{error:'Discord login failed'});const tok=await t.json();
    const me=await fetch('https://discord.com/api/v10/users/@me',{headers:{Authorization:'Bearer '+tok.access_token},signal:AbortSignal.timeout(15000)});if(!me.ok)return send(res,502,{error:'Discord identity unavailable'});const u=await me.json();
    if(!await access(u.id))return send(res,403,{error:'Not whitelisted'});
    const ticket=token();tickets.set(ticket,{u,expires:Date.now()+60000});return redirect(res,origin+'/#ada_ticket='+ticket);
   }
   if(req.headers.origin!==origin)return send(res,403,{error:'Origin denied'});
   if(url.pathname==='/dashboard/exchange'&&req.method==='POST'){
    const b=await body(req),t=tickets.get(b.ticket);tickets.delete(b.ticket);if(!t||t.expires<Date.now())return send(res,403,{error:'Expired login'});
    const k=token();sessions.set(k,{u:t.u,expires:Date.now()+3600000});return send(res,200,{token:k});
   }
   const key=(req.headers.authorization||'').replace(/^Bearer /,''),s=sessions.get(key);
   if(!s||s.expires<Date.now()||!await access(s.u.id))return send(res,401,{error:'Sign in required'});
   const id=s.u.id;
   if(url.pathname==='/dashboard/logout'&&req.method==='POST'){sessions.delete(key);return send(res,200,{ok:true})}
   if(url.pathname==='/dashboard/state'&&req.method==='GET'){
    const groups=await Promise.all(ids.map(async g=>({id:g,name:await groupName(g)})));
    const tags=(await tagOptions()).filter(x=>canGive(id,x.g,x.r.path)).map(x=>({key:x.key,group:x.g,name:x.r.displayName}));
    return send(res,200,{me:{id,username:s.u.username,level:owner(id)?'owner':founder(id)?'founder':'staff'},online:client.isReady(),groups,tags,users:founder(id)?state.users:[],roles:founder(id)?state.roles:[],founders:owner(id)?state.founders:[],access:founder(id)?state.access:{},history:founder(id)?state.history:state.history.filter(x=>x.actor===id),blacklist:founder(id)?state.blacklist:[],locks:founder(id)?state.locks:[],watch:founder(id)?state.watch:{},auditChannel:founder(id)?state.auditChannel:null});
   }
   if(url.pathname==='/dashboard/action'&&req.method==='POST'){
    const b=await body(req),i=actor(id);
    if(b.action==='tag'){
     const opt=(await tagOptions()).find(x=>x.key===b.role);if(!opt||!canGive(id,opt.g,opt.r.path))return send(res,403,{error:'Tag not allowed'});
     const u=await user(String(b.username||''));const m=(await members(opt.g)).find(x=>x.user==='users/'+u.id);if(!m)return send(res,400,{error:'Not a member'});
     if(!founder(id)&&(m.roles||[m.role]).some(p=>state.locks.includes(p)||!approved(opt.g,p)))return send(res,403,{error:'Current role protected'});
     await api(m.path,'PATCH',{role:opt.r.path});audit(i,'tag-change',{group:opt.g,user:u.name,from:m.role||m.roles,to:opt.r.displayName});return send(res,200,{ok:true});
    }
    if(!founder(id))return send(res,403,{error:'Founder required'});
    if(b.action==='staff'&&owner(id)){
     if(!/^\d{17,20}$/.test(b.id||''))return send(res,400,{error:'Invalid Discord ID'});
     const arr=b.kind==='role'?state.roles:state.users;const idx=arr.indexOf(b.id);if(b.enabled&&idx<0)arr.push(b.id);if(!b.enabled&&idx>=0)arr.splice(idx,1);await save();audit(i,'staff-access',{target:b.id,enabled:!!b.enabled,kind:b.kind});return send(res,200,{ok:true});
    }
    if(b.action==='founder'&&owner(id)){
     if(!/^\d{17,20}$/.test(b.id||'')||b.id===e.OWNER_ID)return send(res,400,{error:'Invalid ID'});
     const idx=state.founders.indexOf(b.id);if(b.enabled&&idx<0)state.founders.push(b.id);if(!b.enabled&&idx>=0)state.founders.splice(idx,1);await save();audit(i,'founder-whitelist',{target:b.id,enabled:!!b.enabled});return send(res,200,{ok:true});
    }
    if(b.action==='access'){
     if(!/^\d{17,20}$/.test(b.id||''))return send(res,400,{error:'Invalid ID'});
     const keys=(await tagOptions()).map(x=>x.key);if(b.access!=='all'&&(!Array.isArray(b.access)||b.access.some(x=>!keys.includes(x))))return send(res,400,{error:'Invalid tags'});
     state.access[b.id]=b.access;await save();audit(i,'tag-access',{user:b.id,access:b.access});return send(res,200,{ok:true});
    }
    if(b.action==='lock'){
     const opt=(await tagOptions()).find(x=>x.key===b.role);if(!opt)return send(res,400,{error:'Invalid tag'});
     const idx=state.locks.indexOf(opt.r.path);if(b.enabled&&idx<0)state.locks.push(opt.r.path);if(!b.enabled&&idx>=0)state.locks.splice(idx,1);await save();audit(i,'tag-lock',{role:opt.key,enabled:!!b.enabled});return send(res,200,{ok:true});
    }
    if(b.action==='blacklist'){
     const u=await user(String(b.username||''));const v=String(u.id),idx=state.blacklist.indexOf(v);if(b.enabled&&idx<0)state.blacklist.push(v);if(!b.enabled&&idx>=0)state.blacklist.splice(idx,1);await save();audit(i,'blacklist',{user:u.name,enabled:!!b.enabled});return send(res,200,{ok:true});
    }
    return send(res,400,{error:'Unsupported action'});
   }
   return send(res,404,{error:'Not found'});
  }catch(err){console.error('Dashboard:',err.message);return send(res,500,{error:'Request failed'})}
 });
 server.listen(Number(e.PORT),'0.0.0.0');
 setInterval(()=>{const now=Date.now();for(const [k,v] of states)if(v<now)states.delete(k);for(const m of [tickets,sessions])for(const [k,v] of m)if(v.expires<now)m.delete(k)},60000).unref();
}
