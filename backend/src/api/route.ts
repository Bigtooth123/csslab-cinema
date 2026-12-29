import {searchMovies,lookup} from '../movies'
import {env} from 'cloudflare:workers'
import {verifyGoogle} from '../google'
import {hash,random,cookie} from '../session'
export const dynamic='force-dynamic'
const reply=(data:unknown,status=200,raw?:string)=>Response.json(data,{status,headers:{'Cache-Control':'private,no-store',...(raw===undefined?{}:{'X-Club-Session':raw})}})
const fail=(error:string)=>reply({error},400)
const q=(sql:string,...args:unknown[])=>env.DB!.prepare(sql).bind(...args)
const now=()=>new Date().toISOString()
const enc=new TextEncoder()
const googleClient=()=>String((env as unknown as {GOOGLE_CLIENT_ID?:string}).GOOGLE_CLIENT_ID||'')
const googleAdmin=()=>String((env as unknown as {GOOGLE_ADMIN_EMAIL?:string}).GOOGLE_ADMIN_EMAIL||'').toLowerCase()
const googleEnabled=()=>!!googleClient()&&/^[^@]+@gs\.ncku\.edu\.tw$/.test(googleAdmin())
const displayName="CASE WHEN g.sub IS NOT NULL AND m.name LIKE 'google:%' THEN substr(g.email,1,instr(g.email,'@')-1) ELSE m.name END"

export async function derive(password:string,salt=random(),iterations=600000):Promise<string>{
 const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits'])
 let bits
 try{bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',iterations,salt:enc.encode(salt)},key,256)}
 catch(e){if(iterations===600000)return derive(password,salt,100000);throw e}
 return ['pbkdf2',iterations,salt,btoa(String.fromCharCode(...new Uint8Array(bits)))].join(':')
}
async function verify(password:string,stored:string){
 const [,n,salt]=stored.split(':')
 if(!salt)return false
 const calculated=await derive(password,salt,Number(n))
 let diff=calculated.length^stored.length
 for(let i=0;i<stored.length;i++)diff|=stored.charCodeAt(i)^calculated.charCodeAt(i)
 return diff===0
}
async function gravatarHash(email?:string|null):Promise<string|null>{
 if(!email)return null
 const normalized=email.trim().toLowerCase()
 if(!normalized)return null
 const bytes=await crypto.subtle.digest('SHA-256',enc.encode(normalized))
 return Array.from(new Uint8Array(bytes)).map(b=>b.toString(16).padStart(2,'0')).join('')
}
// Avatar storage is optional: never block core voting if its schema is unavailable.
let avatarReady=false
async function ensureAvatarStorage(){
 if(avatarReady)return true
 try{
  await q('CREATE TABLE IF NOT EXISTS member_avatars (member INTEGER PRIMARY KEY, hash TEXT NOT NULL)').run()
  avatarReady=true
  return true
 }catch{return false}
}
async function member(req:Request){
 const key=cookie(req,'club')
 if(!key)return null
 const row=await q('SELECT m.id,'+displayName+' AS name,g.email AS account FROM sessions s JOIN members m ON m.id=s.uid LEFT JOIN google_accounts g ON g.member=m.id WHERE s.token=? AND s.expires>? AND m.active=1'+(googleEnabled()?" AND g.sub IS NOT NULL AND s.name='google'":''),await hash(key),now()).first<{id:number,name:string,account:string|null,customAvatar:string|null}>()
 if(!row)return null
 let customAvatar:string|null=null
 if(await ensureAvatarStorage()){
  try{customAvatar=(await q('SELECT hash FROM member_avatars WHERE member=?',row.id).first<{hash:string}>())?.hash||null}catch{avatarReady=false}
 }
 const avatar=customAvatar||await gravatarHash(row.account)
 return {id:row.id,name:row.name,account:row.account,avatar,hasCustomAvatar:!!customAvatar}
}
export async function initialize(){ /* D1 migrations and private seed run at deployment. */ }
const clock="strftime('%Y-%m-%dT%H:%M:%fZ','now')"
const eligible="(r.subset IS NULL OR p.id IN (SELECT value FROM json_each(r.subset))) AND (r.parent IS NULL OR p.id IN (SELECT film FROM choices WHERE film IN (SELECT id FROM pool WHERE removed=0 AND watched IS NULL) AND round=r.parent GROUP BY film HAVING count(*)=(SELECT max(n) FROM (SELECT count(*) n FROM choices WHERE film IN (SELECT id FROM pool WHERE removed=0 AND watched IS NULL) AND round=r.parent GROUP BY film))))"

const unpack=(v:string)=>Uint8Array.from(atob(v),c=>c.charCodeAt(0))
async function hookKey(){
 return crypto.subtle.importKey('raw',unpack((env as unknown as {NOTIFICATION_KEY:string}).NOTIFICATION_KEY),'AES-GCM',false,['encrypt','decrypt'])
}
const discordSecret=()=>String((env as unknown as {DISCORD_WEBHOOK_URL?:string}).DISCORD_WEBHOOK_URL||'').trim()
type DiscordResult={ok:boolean,status:number,code?:number,error?:string}
const validDiscordURL=(url:string)=>/^https:\/\/discord\.com\/api\/webhooks\/\d+\/[\w.-]{20,}$/.test(url)
const disabledHook='v2:disabled'
type DiscordChannel={id:string,name:string,url:string}
const maxDiscordChannels=6
async function savedDiscord(){return q('SELECT payload FROM hooks WHERE id=?',1).first<{payload:string}>()}
async function decryptHook(payload:string){
 const bytes=unpack(payload)
 return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},await hookKey(),bytes.slice(12)))
}
async function discordChannels(h?:{payload:string}|null):Promise<DiscordChannel[]>{
 if(h===undefined)h=await savedDiscord()
 if(h?.payload===disabledHook)return []
 if(h?.payload.startsWith('v3:')){
  const channels=JSON.parse(await decryptHook(h.payload.slice(3))) as DiscordChannel[]
  if(!Array.isArray(channels)||channels.length>maxDiscordChannels||channels.some(c=>typeof c.id!=='string'||typeof c.name!=='string'||!validDiscordURL(c.url)))throw Error('invalid webhook configuration')
  return channels
 }
 const configured=discordSecret(),preferred=h?.payload.startsWith('v2:')
 if(configured&&!preferred)return [{id:'legacy',name:'電影會公告頻道',url:configured}]
 if(!h)return []
 const url=(await decryptHook(preferred?h.payload.slice(3):h.payload)).trim()
 return [{id:'legacy',name:'電影會公告頻道',url}]
}
async function storeDiscord(channels:DiscordChannel[],previous:{payload:string}|null){
 const iv=crypto.getRandomValues(new Uint8Array(12))
 const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},await hookKey(),enc.encode(JSON.stringify(channels)))
 const payload='v3:'+btoa(String.fromCharCode(...iv,...new Uint8Array(ct)))
 const result=previous?await q('UPDATE hooks SET payload=? WHERE id=1 AND payload=?',payload,previous.payload).run():await q('INSERT OR IGNORE INTO hooks VALUES(1,?)',payload).run()
 return !!result.meta.changes
}
async function discordList(){
 try{return {channels:(await discordChannels()).map(({id,name})=>({id,name}))}}
 catch{return {channels:[],discordError:'無法解密既有通知設定，請確認 NOTIFICATION_KEY。'}}
}
async function verifyDiscordURL(url:string):Promise<string>{
 const controller=new AbortController()
 const timeout=setTimeout(()=>controller.abort(),10000)
 try{
  const res=await fetch(url,{method:'GET',redirect:'manual',signal:controller.signal,headers:{'User-Agent':'DiscordBot (https://barry0708.github.io/csslab-cinema/, 1.0)'}})
  if(res.ok)return ''
  const body=await res.json().catch(()=>({})) as {code?:number}
  return res.status===404?'此 Webhook 已失效（HTTP 404，Discord '+(body.code||10015)+'），請從 Discord 重新複製有效網址。':'Discord 無法驗證 Webhook（HTTP '+res.status+(body.code?'，Discord '+body.code:'')+'）'
 }catch{return 'Discord 連線失敗，尚未更改通知設定。'}
 finally{clearTimeout(timeout)}
}
type DiscordEmbed={title:string,description:string,url?:string,color:number,image?:{url:string},fields?:{name:string,value:string,inline?:boolean}[]}
function winnerPoster(value:string|null|undefined){
 if(!value)return ''
 try{
  const url=new URL(value)
  if(url.protocol!=='https:'||url.username||url.password||!(/^[\w.-]+\.mzstatic\.com$/.test(url.hostname)||['images.metahub.space','image.tmdb.org','m.media-amazon.com'].includes(url.hostname)))return ''
  return url.href.replace('/poster/small/','/poster/medium/').replace('100x100bb','400x400bb')
 }catch{return ''}
}
function winnerTrailer(value:string|null|undefined,title:string,year:string|null|undefined){
 try{
  const url=new URL(value||'')
  if(url.protocol==='https:'&&!url.username&&!url.password){
   const host=url.hostname
   const video=host==='youtu.be'?url.pathname.split('/')[1]:['youtube.com','www.youtube.com','m.youtube.com'].includes(host)?url.searchParams.get('v')||url.pathname.match(/^\/(?:embed|shorts|live)\/([\w-]{11})(?:\/|$)/)?.[1]:''
   if(video&&/^[\w-]{11}$/.test(video))return '[▶ 觀看電影預告](https://www.youtube.com/watch?v='+video+')'
  }
 }catch{}
 return '[搜尋電影預告](https://www.youtube.com/results?search_query='+encodeURIComponent(title+' '+(year||'')+' 官方預告')+')'
}
async function sendDiscord(channel:DiscordChannel,embed:DiscordEmbed):Promise<DiscordResult>{
 const config={url:channel.url,source:channel.name}
 if(!validDiscordURL(config.url))return {ok:false,status:0,error:'Webhook 格式錯誤'}
 const controller=new AbortController()
 const timeout=setTimeout(()=>controller.abort(),15000)
 try{
  const resp=await fetch(config.url+'?wait=true',{method:'POST',redirect:'manual',signal:controller.signal,headers:{'Content-Type':'application/json','User-Agent':'DiscordBot (https://barry0708.github.io/csslab-cinema/, 1.0)'},body:JSON.stringify({embeds:[embed],allowed_mentions:{parse:[]}})})
  if(resp.ok)return {ok:true,status:resp.status}
  const result=await resp.json().catch(()=>({})) as {code?:number}
  return {ok:false,status:resp.status,code:result.code||0,error:'Discord 拒絕通知（來源：'+config.source+'）'}
 }catch(e){
  const name=e instanceof Error?e.name:'Error'
  const kind=controller.signal.aborted?'連線逾時':name==='TypeError'?'網路請求失敗':name==='AbortError'?'請求中止':'Worker 連線例外'
  return {ok:false,status:0,error:'Discord '+kind+'（來源：'+config.source+'）'}
 }finally{clearTimeout(timeout)}
}
async function testDiscord(channelId:string){
 try{
  const channel=(await discordChannels()).find(c=>c.id===channelId)
  if(!channel)return fail('找不到通知頻道，請重新整理')
  const result=await sendDiscord(channel,{title:'🎬 CSSLAB電影會｜通知連線測試',description:'這是正式網站的 Discord 通知測試，不代表投票開始。',url:env.FRONTEND_URL,color:5763719})
  return reply(result,result.ok?200:502)
 }catch{return fail('無法讀取通知設定')}
}
async function notify(id:number){
 try{
 const r=await q('SELECT r.*,p.title,p.year,p.poster,p.summary,p.trailer FROM rounds r LEFT JOIN pool p ON r.winner=p.id WHERE r.id=?',id).first<{title:string|null,year:string|null,poster:string|null,summary:string|null,trailer:string|null,winner:number|null,status:string,parent:number,subset:string,deadline:string,screening:string,showtime:string}>()
 if(!r||r.status==='tie')return
 const label=r.parent?'平票對決':r.subset?'限定對決':'電影投票'
 let description=''
 if(r.status==='open'){
  description='請大家前往電影會網站投票！'
  if(r.deadline)description+='\n截止時間：<t:'+Math.floor(Date.parse(r.deadline)/1000)+':F>'
  if(r.subset||r.parent){
   const candidates=await q(`SELECT p.title FROM pool p JOIN rounds r ON r.id=? WHERE p.removed=0 AND p.watched IS NULL AND ${eligible} ORDER BY p.id`,id).all<{title:string}>()
   description+='\n候選電影：'+candidates.results.map(x=>'《'+x.title+'》').join('、')
  }
 }else if(r.status==='runoff'){
  const leaders=await q('WITH totals AS (SELECT p.title,p.id,count(*) n FROM choices c JOIN pool p ON p.id=c.film WHERE c.round=? AND p.removed=0 AND p.watched IS NULL GROUP BY p.id) SELECT title FROM totals WHERE n=(SELECT max(n) FROM totals)',id).all<{title:string}>()
  description='最高票平手：'+leaders.results.map(x=>'《'+x.title+'》').join('、')+'\n'+'已自動開啟平票對決，請大家再投一次（每人一票）。'
 }else description=r.title?'勝出電影：《'+r.title+'》':'本輪無人投票。'
 if(r.screening)description+='\n觀影日期：'+r.screening+' '+(r.showtime||'時間待定')+'（台灣時間）'
 const embed:DiscordEmbed={title:'🎬 CSSLAB電影會｜'+label+(r.status==='open'?'開始':'結束'),description:description.slice(0,4000),url:env.FRONTEND_URL,color:r.status==='open'?15105570:r.status==='runoff'?15844367:5763719}
 if(r.status==='closed'&&r.winner&&r.title){
  const title='《'+r.title+'》'+(r.year?'（'+r.year+'）':'')
  embed.title='🏆 CSSLAB電影會｜'+label+'結果'
  const heading='**勝出電影：'+title+'**'+(r.screening?'\n觀影日期：'+r.screening+' '+(r.showtime||'時間待定')+'（台灣時間）':'')
  const summary=r.summary?.trim()||'暫無電影簡介'
  const space=Math.max(0,3900-heading.length-10)
  embed.description=heading+'\n\n**電影簡介**\n'+(summary.length>space?summary.slice(0,Math.max(0,space-1))+'…':summary)
  const poster=winnerPoster(r.poster)
  if(poster)embed.image={url:poster}
  embed.fields=[{name:'預告片',value:winnerTrailer(r.trailer,r.title,r.year)}]
 }
 const channels=await discordChannels()
 const results=await Promise.all(channels.map(channel=>sendDiscord(channel,embed)))
 for(const result of results)if(!result.ok)console.warn('Discord notification failed',result.status,result.code||0)

 }catch{console.warn('Discord notification failed')}
}
export async function settle(manual=0,extra=false){
 const due=await q(`SELECT id FROM rounds WHERE status='open' AND subset IS ${extra?'NOT ':''}NULL AND (deadline<=${clock} OR id=?) LIMIT 1`,manual).first<{id:number}>()
 if(!due)return false
 const [result]=await env.DB!.batch([q(`WITH totals AS (SELECT film,count(*) n FROM choices WHERE film IN (SELECT id FROM pool WHERE removed=0 AND watched IS NULL) AND round=? GROUP BY film),
 leaders AS (SELECT film FROM totals WHERE n=(SELECT max(n) FROM totals))
 UPDATE rounds SET ended=CASE WHEN deadline<=${clock} THEN deadline ELSE ${clock} END,
 status=CASE (SELECT count(*) FROM leaders) WHEN 0 THEN 'empty' WHEN 1 THEN 'closed' ELSE CASE WHEN parent IS NULL AND subset IS NULL THEN 'runoff' ELSE 'tie' END END,
 winner=CASE WHEN (SELECT count(*) FROM leaders)=1 THEN (SELECT film FROM leaders LIMIT 1) END
 WHERE id=? AND status='open' AND (deadline<=${clock} OR id=?)`,due.id,due.id,manual),
 q("INSERT INTO rounds(status,started,parent,screening,showtime,subset) SELECT 'open',?,id,screening,showtime,subset FROM rounds WHERE id=? AND status='runoff' AND NOT EXISTS(SELECT 1 FROM rounds WHERE parent=?)",now(),due.id,due.id)])
 if(result.meta.changes)await notify(due.id)
 return !!result.meta.changes
}
// Member pages are visible to every signed-in member. Emails only feed the avatar hash, and
// anonymous reviews never show up, not even in a count: a count change would point at the author.
const memberFrom='FROM members m LEFT JOIN google_accounts g ON g.member=m.id'
async function memberAvatars(){
 const custom=new Map<number,string>()
 if(await ensureAvatarStorage()){
  try{for(const a of (await q('SELECT member,hash FROM member_avatars').all<{member:number,hash:string}>()).results)custom.set(a.member,a.hash)}catch{avatarReady=false}
 }
 return async(id:number,email:string|null)=>custom.get(id)||await gravatarHash(email)
}
async function memberList(){
 const rows=await q('SELECT m.id,'+displayName+' AS name,g.email AS email,(SELECT count(*) FROM pool p WHERE p.author=m.id AND p.removed=0) AS nominations,(SELECT count(*) FROM reviews r JOIN pool p ON p.id=r.film WHERE r.member=m.id AND r.anonymous=0 AND p.removed=0) AS reviews '+memberFrom+' WHERE m.active=1 ORDER BY nominations DESC,reviews DESC,m.id').all<{id:number,name:string,email:string|null,nominations:number,reviews:number}>()
 const avatar=await memberAvatars()
 return Promise.all(rows.results.map(async({email,...m})=>({...m,avatar:await avatar(m.id,email)})))
}
async function memberProfile(id:number){
 const person=await q('SELECT m.id,'+displayName+' AS name,g.email AS email '+memberFrom+' WHERE m.id=? AND m.active=1',id).first<{id:number,name:string,email:string|null}>()
 if(!person)return null
 const [nominations,reviews,votes]=await env.DB!.batch([
 q('SELECT id FROM pool WHERE author=? AND removed=0 ORDER BY id DESC',id),
 q('SELECT r.film,r.score FROM reviews r JOIN pool p ON p.id=r.film WHERE r.member=? AND r.anonymous=0 AND p.removed=0 ORDER BY r.updated DESC',id),
 q("SELECT r.id AS round,r.status,r.started,r.parent,CASE WHEN r.subset IS NULL THEN 0 ELSE 1 END AS extra,c.film FROM choices c JOIN rounds r ON r.id=c.round JOIN pool p ON p.id=c.film WHERE c.member=? AND r.status<>'cancelled' AND p.removed=0 ORDER BY r.id DESC,c.rowid",id)])
 const rated=reviews.results as {film:number,score:number|null}[]
 const avatar=await (await memberAvatars())(person.id,person.email)
 return {id:person.id,name:person.name,avatar,nominations:(nominations.results as {id:number}[]).map(x=>x.id),ratings:rated.filter(x=>x.score),reviewCount:rated.length,votes:votes.results}
}
export async function GET(req:Request){
 await initialize()
 const me=await member(req)
 const params=new URL(req.url).searchParams
 if(!me){
  if(googleEnabled()&&params.has('google')){
   const nonce=random()
   await env.DB!.batch([q("DELETE FROM passes WHERE expires<=?",Date.now()),q("INSERT INTO passes(token,member,expires) VALUES(?,NULL,?)",'google:'+await hash(nonce),Date.now()+600000)])
   return reply({me:null,google:{clientId:googleClient(),nonce}})
  }
  return reply({me:null,googleOnly:googleEnabled()})
 }
 const term=params.get('search')?.trim().slice(0,100)
 if(term)return reply({list:await searchMovies(term)})
 const name=params.get('details')?.trim().slice(0,100)
 if(name)return reply(await lookup(name,params.get('year')||'',params.get('link')||''))
 const extra=params.get('extra')==='1'
 const channel=extra?'IS NOT NULL':'IS NULL'
 await Promise.all([settle(0,false),settle(0,true)])
 if(params.has('voters')){
 const rows=await q("SELECT "+displayName+" AS name FROM choices b JOIN members m ON m.id=b.member LEFT JOIN google_accounts g ON g.member=m.id JOIN rounds r ON b.round=r.id WHERE b.film=? AND ((r.status IN ('open','tie','closed') AND r.subset "+channel+") OR (r.status='done' AND r.winner=b.film)) ORDER BY b.rowid",Number(params.get('voters'))||0).all<{name:string}>()
 return reply({names:rows.results.map(x=>x.name)})
 }
 if(params.has('members'))return reply({members:await memberList()})
 if(params.has('member')){
  const profile=await memberProfile(Number(params.get('member'))||0)
  return profile?reply(profile):fail('找不到這位成員')
 }
 const [films,round,votes,users,reviews]=await env.DB!.batch([
 q(`WITH current_round AS MATERIALIZED (
  SELECT * FROM rounds WHERE subset ${channel} ORDER BY id DESC LIMIT 1
 ), vote_totals AS MATERIALIZED (
  SELECT c.film,count(*) AS n FROM choices c JOIN pool candidate ON candidate.id=c.film
  WHERE c.round=(SELECT parent FROM current_round) AND candidate.removed=0 AND candidate.watched IS NULL
  GROUP BY c.film
 ), leaders AS MATERIALIZED (
  SELECT film FROM vote_totals WHERE n=(SELECT max(n) FROM vote_totals)
 )
 SELECT p.*,${displayName} AS name,
  (r.subset IS NULL OR p.id IN (SELECT value FROM json_each(r.subset)))
  AND (r.parent IS NULL OR p.id IN (SELECT film FROM leaders)) AS eligible
 FROM pool p JOIN members m ON p.author=m.id LEFT JOIN google_accounts g ON g.member=m.id
 LEFT JOIN current_round r ON 1=1 WHERE p.removed=0 ORDER BY p.watched DESC,p.id DESC`),
 q(`SELECT * FROM rounds WHERE subset ${channel} ORDER BY id DESC LIMIT 1`),
 // Archived rounds are never shown here. Starting from rounds (CROSS JOIN pins that order) reads
 // only the votes of the other rounds instead of the whole history on every refresh.
 q("SELECT b.film, CASE WHEN b.member=? THEN b.member END AS member,b.member AS _uid,g.email AS _email,"+displayName+" AS name FROM rounds r CROSS JOIN choices b ON b.round=r.id JOIN members m ON m.id=b.member LEFT JOIN google_accounts g ON g.member=m.id WHERE r.status IN ('open','tie','closed') AND r.subset "+channel+" ORDER BY b.rowid",me.id),
 q('SELECT m.id,'+displayName+' AS name,m.active,g.email AS account FROM members m LEFT JOIN google_accounts g ON g.member=m.id WHERE ?=1',me.id),
 q("SELECT r.film,CASE WHEN r.anonymous=0 OR r.member=? THEN r.member ELSE NULL END AS member,r.score,r.body,r.updated,r.anonymous,CASE WHEN r.anonymous=1 THEN '匿名' ELSE "+displayName+" END AS name,CASE WHEN r.anonymous=1 THEN NULL ELSE g.email END AS _email FROM reviews r JOIN members m ON m.id=r.member LEFT JOIN google_accounts g ON g.member=m.id ORDER BY r.updated DESC",me.id)])
 const avatarMap=new Map<number,string>()
 if(await ensureAvatarStorage()){
  try{for(const a of (await q('SELECT member,hash FROM member_avatars').all<{member:number,hash:string}>()).results)avatarMap.set(a.member,a.hash)}catch{avatarReady=false}
 }
 const safeReviews=await Promise.all((reviews.results as Record<string,unknown>[]).map(async({_email,...r})=>({...r,avatar:r.anonymous?null:(avatarMap.get(Number(r.member))||await gravatarHash(typeof _email==='string'?_email:null))})))
 const safeVotes=await Promise.all((votes.results as Record<string,unknown>[]).map(async({_uid,_email,...v})=>({...v,uid:Number(_uid),avatar:avatarMap.get(Number(_uid))||await gravatarHash(typeof _email==='string'?_email:null)})))
 const discord=me.id===1?await discordList():{channels:[]}
 return reply({me,googleOnly:googleEnabled(),linked:discord.channels.length>0,...discord,films:films.results,round:round.results[0]||{},votes:safeVotes,users:users.results,reviews:safeReviews})
}
export async function POST(req:Request){
 await initialize()
 if(req.headers.get('content-type')!=='application/json'||req.headers.get('origin')!==env.FRONTEND_ORIGIN)return fail('請從本站操作')
 const b=await req.json() as Record<string,string>
 const val=(key:string,len=100)=>typeof b[key]==='string'?b[key].trim().slice(0,len):''
 const extra=Number(b.extra)===1
 const action=b.action,name=val('name',24),time=Date.now(),id=Number(b.id)||0,round=Number(b.round)||0
 if(action==='google'){
  if(!googleEnabled())return fail('Google 登入尚未設定')
  const bucket='limit:'+await hash((req.headers.get('cf-connecting-ip')||'unknown')+':'+Math.floor(time/300000))
  const limit=await q('INSERT INTO passes(token,member,expires) VALUES(?,-1,?) ON CONFLICT(token) DO UPDATE SET member=member-1 RETURNING member',bucket,time+300000).first<{member:number}>()
  if(limit&&limit.member< -25)return fail('嘗試次數過多，請五分鐘後再試')
  let identity
  try{identity=await verifyGoogle(String(b.credential||''),googleClient())}catch{return fail('僅限已驗證的 @gs.ncku.edu.tw Google 帳號登入，請重試')}
  const used=await q('DELETE FROM passes WHERE token=? AND member IS NULL AND expires>?','google:'+await hash(identity.nonce),time).run()
  if(!used.meta.changes)return fail('登入驗證已到期，請重新整理')
  const {sub,email}=identity
  let user=await q('SELECT m.id,m.active,g.email FROM google_accounts g JOIN members m ON m.id=g.member WHERE g.sub=?',sub).first<{id:number,active:number,email:string}>()
  if(!user){
   if(email===googleAdmin()){
    await q('INSERT OR IGNORE INTO google_accounts(sub,email,member) SELECT ?,?,id FROM members WHERE id=1 AND active=1',sub,email).run()
   }else{
    const internal='google:'+sub
    // Never claim an existing account by name; the verified subject is the identity.
    await env.DB!.batch([q('INSERT OR IGNORE INTO members(name,secret) VALUES(?,?)',internal,random()),q('INSERT OR IGNORE INTO google_accounts(sub,email,member) SELECT ?,?,id FROM members WHERE name=? AND id<>1',sub,email,internal)])
   }
   user=await q('SELECT m.id,m.active,g.email FROM google_accounts g JOIN members m ON m.id=g.member WHERE g.sub=?',sub).first<{id:number,active:number,email:string}>()
  }
  if(!user||!user.active||user.email!==email||(user.id===1&&email!==googleAdmin()))return fail('帳號已停用或綁定不符，請聯絡管理員')
  const raw=random()
  await env.DB!.batch([q('DELETE FROM sessions WHERE expires<?',now()),q('INSERT INTO sessions VALUES(?,?,?,?)',await hash(raw),String(user.id),'google',new Date(time+30*86400000).toISOString())])
  return reply({},200,raw)
 }
 if(googleEnabled()&&['login','join','change'].includes(action))return fail('請使用成大 Google 帳號登入')
 const password=typeof b.password==='string'?b.password:''
 if(['join','change'].includes(action)){
 if(password.length>1024)return fail('密碼過長')
 if(!password.trim())return fail('密碼不能留空或只有空白')
 if(password!==b.confirm)return fail('兩次輸入的密碼不一致')
 }
 if(['login','change','join'].includes(action)){
 const bucket='limit:'+await hash((req.headers.get('cf-connecting-ip')||name)+':'+Math.floor(time/300000))
 await q('DELETE FROM passes WHERE expires<=?',time).run()
 const result=await q('INSERT INTO passes(token,member,expires) VALUES(?,-1,?) ON CONFLICT(token) DO UPDATE SET member=member-1 RETURNING member',bucket,time+300000).first<{member:number}>()
 if(result&&result.member< -25)return fail('嘗試次數過多，請五分鐘後再試')
 }
 if(action==='change'){
 const current=await member(req)
 const record=current&&await q('SELECT id,secret FROM members WHERE id=?',current.id).first<{id:number,secret:string}>()
 if(!record)return fail('請重新登入')
 if(!b.old||!await verify(b.old,record.secret))return fail('原密碼錯誤')
 const key=await derive(password),raw=random(),uid=String(record.id)
 const [changed]=await env.DB!.batch([
 q('UPDATE members SET secret=? WHERE id=? AND secret=?',key,record.id,record.secret),
 q('DELETE FROM sessions WHERE uid=? AND EXISTS(SELECT 1 FROM members WHERE secret=?)',uid,key),
 q('DELETE FROM passes WHERE member=?',record.id),
 q('INSERT INTO sessions SELECT ?,CAST(id AS TEXT),name,? FROM members WHERE secret=?',await hash(raw),new Date(time+30*86400000).toISOString(),key)])
 return changed.meta.changes?reply({},200,raw):fail('帳號已更新，請重新登入')
 }
 if(action==='login'||action==='join'){
 let user

 if(action==='join'){
 if(!name)return fail('請填寫帳號')
 const key=await derive(password)
 const added=await q('INSERT OR IGNORE INTO members(name,secret) SELECT ?,? WHERE NOT EXISTS(SELECT 1 FROM members WHERE name=? COLLATE NOCASE) AND EXISTS(SELECT 1 FROM members WHERE id=1)',name,key,name).run()
 if(!added.meta.changes)return fail('此帳號已有人使用，請改用登入或換一個帳號')
 user=await q('SELECT id,name FROM members WHERE secret=?',key).first()
 }else{
 const rec=await q('SELECT id,name,secret FROM members WHERE name=? AND active=1',name).first<{id:number,name:string,secret:string}>()
 if(!rec||!password||!await verify(password,rec.secret))return fail('帳號或密碼錯誤')
 user=rec
 }
 if(!user)return fail('登入失敗，請再試一次')
 const raw=random()
 await env.DB!.batch([q('DELETE FROM sessions WHERE expires<?',now()),q('INSERT INTO sessions VALUES(?,?,?,?)',await hash(raw),String(user.id),user.name,new Date(time+30*86400000).toISOString())])
 return reply({},200,raw)
 }
 const me=await member(req)
 if(!me)return fail('請重新登入')
 const admin=me.id===1
 if(admin&&action==='discordTest')return testDiscord(val('channelId',80)||'legacy')
 if(admin&&(action==='discordAdd'||action==='discordRemove'||action==='discord')){
  try{
   const previous=await savedDiscord()
   const channels=await discordChannels(previous)
   if(action==='discordRemove'){
    const channelId=val('channelId',80)
    if(!channels.some(c=>c.id===channelId))return fail('找不到通知頻道')
    return await storeDiscord(channels.filter(c=>c.id!==channelId),previous)?reply({}):fail('通知設定已更新，請重試')
   }
   const url=val('hook',500)
   if(!validDiscordURL(url))return fail('請使用 Discord 頻道的完整 Webhook 網址')
   const hookId=url.split('/')[5]
   if(channels.some(c=>c.url.split('/')[5]===hookId))return fail('此 Webhook 已經設定')
   if(channels.length>=maxDiscordChannels)return fail('最多可設定六個通知頻道')
   const error=await verifyDiscordURL(url)
   if(error)return fail(error)
   const name=val('channelName',60)||'Webhook '+(channels.length+1)
   const updated=[...channels,{id:random(),name,url}]
   return await storeDiscord(updated,previous)?reply({}):fail('通知設定已更新，請重試')
  }catch{return fail('無法加密或讀取 Webhook，請確認 NOTIFICATION_KEY。')}
 }
 if(action==='logout'){
 await q('DELETE FROM sessions WHERE token=?',await hash(cookie(req,'club'))).run()
 return reply({},200,'')
 }
 if(action==='profile'){
  const nickname=val('name',24)
  if(!nickname||/^google:/i.test(nickname)||/[\u0000-\u001f\u007f]/.test(nickname))return fail('請填寫有效的顯示名稱')
  const result=await q('UPDATE members SET name=? WHERE id=? AND NOT EXISTS (SELECT 1 FROM members WHERE name=? COLLATE NOCASE AND id<>?)',nickname,me.id,nickname,me.id).run()
  return result.meta.changes?reply({}):fail('這個名稱已有人使用，請換一個')
 }
 if(action==='gravatar'){
  if(!await ensureAvatarStorage())return fail('頭像設定暫時無法使用，其他功能不受影響')
  const email=val('email',254).toLowerCase()
  if(!email){
   await q('DELETE FROM member_avatars WHERE member=?',me.id).run()
   return reply({avatar:await gravatarHash(me.account),hasCustomAvatar:false})
  }
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return fail('請填寫有效的 Email 格式')
  const avatar=await gravatarHash(email)
  await q('INSERT INTO member_avatars(member,hash) VALUES(?,?) ON CONFLICT(member) DO UPDATE SET hash=excluded.hash',me.id,avatar).run()
  return reply({avatar,hasCustomAvatar:true})
 }
 if(action==='review'){
 const score=b.score?Number(b.score)*2:null,body=val('body',3000),anonymous=b.anonymous==='on'||b.anonymous==='1'||(b.anonymous as unknown)===true?1:0
 if(score!==null&&(!Number.isInteger(score)||score<1||score>10))return fail('請選擇 0.5 至 5 星')
 if(!body&&!score)return fail('請給分或寫下心得')
 const result=await q('INSERT INTO reviews(film,member,score,body,updated,anonymous) SELECT id,?,?,?,?,? FROM pool WHERE id=? AND watched IS NOT NULL AND removed=0 ON CONFLICT(film,member) DO UPDATE SET score=excluded.score,body=excluded.body,updated=excluded.updated,anonymous=excluded.anonymous',me.id,score,body,now(),anonymous,id).run()
 return result.meta.changes?reply({}):fail('只能評論已看電影')
 }
 if(action==='erase'){
 await q('DELETE FROM reviews WHERE film=? AND member=?',id,me.id).run()
 return reply({})
 }
 if(['start','deadline','cast','cancel','watch'].includes(action))await settle(0,extra)
 let sql
 if(action==='add'||(action==='edit'&&admin)){
 const title=val('title'),year=val('year',4),summary=val('summary',4000),poster=val('poster',600),link=val('link',600),trailer=val('trailer',600)
 if(!title)return fail('請填寫片名')
 if(trailer&&!/^https:\/\/(www\.|m\.)?(youtube\.com|youtu\.be)\//i.test(trailer))return fail('請輸入 YouTube HTTPS 連結')
 if(!/[一-鿿]/.test(title))return fail('請填寫中文片名')
 const english=summary&&!/[一-鿿]/.test(summary)
 const original=english?summary:val('original',4000)
 const display=summary

 const args=[title,year,val('director',200),display||original||'簡介待補',original,/^https:\/\/(?:[\w.-]+\.mzstatic\.com|images\.metahub\.space|image\.tmdb\.org|m\.media-amazon\.com)\//.test(poster)?poster:'',/^https:\/\/(?:(?:itunes|tv)\.apple\.com|www\.imdb\.com)\//.test(link)?link:'',trailer]
 const dup='NOT EXISTS(SELECT 1 FROM pool WHERE lower(title)=lower(?) AND year=? AND removed=0 AND id<>?)'
 sql=action==='add'?q('INSERT INTO pool(title,year,director,summary,original,poster,link,trailer,author) SELECT ?,?,?,?,?,?,?,?,? WHERE '+dup,...args,me.id,title,year,-1):q('UPDATE pool SET title=?,year=?,director=?,summary=?,original=?,poster=?,link=?,trailer=? WHERE id=? AND '+dup,...args,id,title,year,id)
 }else if(action==='cast'){
 if(!Array.isArray(b.ids)||b.ids.some((n:unknown)=>!Number.isSafeInteger(n)))return fail('選片無效')
 const ids=JSON.stringify(b.ids)
 const allowed="SELECT p.id FROM pool p WHERE removed=0 AND watched IS NULL AND p.id IN (SELECT value FROM json_each(?)) AND "+eligible
 const guard="SELECT r.id FROM rounds r WHERE r.id=? AND status='open' AND (deadline IS NULL OR deadline>"+clock+") AND ((parent IS NULL AND subset IS NULL) OR ?<=1) AND (SELECT count(*) FROM ("+allowed+"))=?"
 const args=[round,b.ids.length,ids,b.ids.length]
 const [check]=await env.DB!.batch([q(guard,...args),q("DELETE FROM choices WHERE member=? AND round IN ("+guard+")",me.id,...args),q("INSERT INTO choices SELECT r.id,?,value FROM rounds r,json_each(?) WHERE r.id IN ("+guard+")",me.id,ids,...args)])
 return check.results.length?reply({}):fail('投票已結束、選片已變更或超過單選限制')
 }
 else if(admin){
 const day=val('screening',16),at=val('watchTime',8)
 if(day&&(!/^\d{4}-\d{2}-\d{2}$/.test(day)||!Number.isFinite(Date.parse(day))||new Date(day).toISOString().slice(0,10)!==day))return fail('日期無效')
 if(at&&!/^([01]\d|2[0-3]):[0-5]\d$/.test(at))return fail('時間無效')
 const watched=day?day+'T'+(at||'12:00')+':00+08:00':now()
 if(action==='redate'&&day)sql=q('UPDATE pool SET watched=?,watchTime=? WHERE id=? AND watched IS NOT NULL AND removed=0',watched,at||null,id)

 if(action==='decide')sql=q("WITH totals AS (SELECT film,count(*) n FROM choices JOIN pool ON film=pool.id WHERE round=? AND removed=0 AND watched IS NULL GROUP BY film) UPDATE rounds SET winner=?,status='closed' WHERE id=? AND status='tie' AND ? IN (SELECT film FROM totals WHERE n=(SELECT max(n) FROM totals))",round,id,round,id)
 if(action==='schedule')sql=q("UPDATE rounds SET screening=?,showtime=? WHERE id=? AND status='closed'",day||null,at||null,round)
 const idle="NOT EXISTS(SELECT 1 FROM rounds WHERE subset IS "+(extra?'NOT ':'')+"NULL AND status IN ('open','tie','closed'))"
 if(action==='start'||action==='deadline'){
 const ids=Array.isArray(b.ids)?Array.from(new Set((b.ids as unknown[]).map(Number))):[]
 if(extra&&action==='start'){
 if(ids.length<2||ids.some(i=>!Number.isSafeInteger(i)))return fail('請選擇至少兩部電影')
 const valid=await q('SELECT count(*) n FROM pool WHERE watched IS NULL AND removed=0 AND id IN (SELECT value FROM json_each(?))',JSON.stringify(ids)).first<{n:number}>()
 if(valid?.n!==ids.length)return fail('片單已變更，請重新選擇')
 }
 const deadline=b.deadline?new Date(b.deadline):null
 if(deadline&&(!Number.isFinite(deadline.getTime())||deadline.getTime()<=Date.now()))return fail('結束時間必須晚於現在')
 const iso=deadline?.toISOString()||null
 sql=action==='start'?q("INSERT INTO rounds(status,started,deadline,screening,showtime,subset) SELECT 'open',?,?,?,?,? WHERE "+idle+" AND EXISTS(SELECT 1 FROM pool WHERE removed=0 AND watched IS NULL)",now(),iso,day||null,at||null,extra?JSON.stringify(ids):null):
 q(`UPDATE rounds SET deadline=?,showtime=CASE WHEN ? THEN ? ELSE showtime END,screening=CASE WHEN ? THEN ? ELSE screening END WHERE id=? AND status='open' AND (deadline IS NULL OR deadline>${clock})`,iso,Object.hasOwn(b,"watchTime")?1:0,at||null,Object.hasOwn(b,"screening")?1:0,day||null,round)
 }
 if(action==='close')return await settle(round,extra)?reply({}):fail('投票狀態已變更，請重新整理')
 if(action==='cancel')sql=q("UPDATE rounds SET status='cancelled',winner=NULL,ended=? WHERE id=? AND status IN ('open','tie','closed')",now(),round)
 if(action==='watch'){
 const [r]=await env.DB!.batch([q("UPDATE pool SET watched=?,watchTime=? WHERE id=? AND removed=0 AND watched IS NULL AND EXISTS(SELECT 1 FROM rounds WHERE id=? AND winner=? AND status='closed')",watched,at||null,id,round,id),q("UPDATE rounds SET status='done' WHERE id=? AND status='closed' AND winner=?",round,id),q("UPDATE rounds SET status='done' WHERE status='closed' AND winner=? AND EXISTS (SELECT 1 FROM pool WHERE id=? AND watched IS NOT NULL)",id,id),q("UPDATE rounds SET status='cancelled' WHERE status='open' AND NOT EXISTS(SELECT 1 FROM pool p JOIN rounds r ON r.id=rounds.id WHERE p.removed=0 AND p.watched IS NULL AND "+eligible+")")])
 return r.meta.changes?reply({}):fail('狀態已更新')
 }
 if(action==='remove'){
 const [r]=await env.DB!.batch([q('UPDATE pool SET removed=1 WHERE id=? AND removed=0',id),q("UPDATE rounds SET status='cancelled' WHERE status='closed' AND winner=?",id),q("UPDATE rounds SET status='cancelled' WHERE status='open' AND NOT EXISTS(SELECT 1 FROM pool p JOIN rounds r ON r.id=rounds.id WHERE p.removed=0 AND p.watched IS NULL AND "+eligible+")")])
 return r.meta.changes?reply({}):fail('電影已刪除')
 }
 if(action==='toggle')sql=q('UPDATE members SET active=1-active WHERE id=? AND id<>1',id)
 }
 if(!sql)return fail('沒有操作權限')
 const result=await sql.run()
 if(result.meta.changes&&(action==='start'||action==='decide'))await notify(action==='start'?Number(result.meta.last_row_id):round)
 return result.meta.changes?reply({}):fail(action==='vote'?'投票已截止或你已經投過票':action==='add'||action==='edit'?'已有相同電影':'請確認票數、投票狀態或是否已投票')
}


