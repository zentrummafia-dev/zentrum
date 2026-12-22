// ZENTRUM notification signups. Only the server sees authentication secrets.
const HOME = 'https://zntrm.xyz';
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64 = value => Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const json = (body,status=200) => Response.json(body,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const validEmail = email => typeof email === 'string' && email.length <= 254 && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email);
const esc = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const key = env => crypto.subtle.importKey('raw',enc.encode(env.NOTIFICATION_SIGNING_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
async function issue(email,language,env) {
  const payload = b64(enc.encode(JSON.stringify({email,language,expires:Date.now()+30*60*1000})));
  return payload+'.'+b64(await crypto.subtle.sign('HMAC',await key(env),enc.encode(payload)));
}
async function verify(token,env) {
  try {
    if(typeof token!=='string'||token.length>1800||!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
    const [payload,sig]=token.split('.');
    if(!await crypto.subtle.verify('HMAC',await key(env),unb64(sig),enc.encode(payload)))return null;
    const data=JSON.parse(dec.decode(unb64(payload)));
    return validEmail(data.email)&&data.expires>Date.now()?data:null;
  }catch{return null;}
}
async function resend(env,path,method='GET',body) {
  return fetch('https://api.resend.com'+path,{method,headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
}
function page(title,message,token,lang='en',status=200){
  const action=token?`<form method="post" action="/api/notifications/confirm"><input type="hidden" name="token" value="${esc(token)}"><button type="submit">${lang==='de'?'Anmeldung bestätigen':'Confirm sign-up'}</button></form>`:`<a href="${HOME}">${lang==='de'?'Zur Website':'Back to website'}</a>`;
  return new Response(`<!doctype html><html lang="${lang==='de'?'de':'en'}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ZENTRUM MAFIA — ${esc(title)}</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#eaeaea;color:#111;font:16px Arial,sans-serif;padding:20px}main{width:min(420px,100%);border:1px solid #222;padding:28px;background:#f4f4f4}h1{font-size:28px;letter-spacing:-.04em}p{line-height:1.5}button,a{display:inline-block;background:#111;color:#fff;padding:12px 18px;font:inherit;border:0;text-decoration:none;cursor:pointer}</style><main><strong>ZENTRUM MAFIA</strong><h1>${esc(title)}</h1><p>${esc(message)}</p>${action}</main></html>`,{status,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}
function configured(env){return !!(env.RESEND_API_KEY&&env.NOTIFICATION_SIGNING_SECRET?.length>=32&&env.RESEND_SEGMENT_ID&&env.SIGNUP_LIMIT);}
async function signup(request,env){
  if(request.method!=='POST')return json({ok:false},405);
  if(!configured(env))return json({ok:false},503);
  const origin=request.headers.get('Origin');
  if(origin!==new URL(request.url).origin)return json({ok:false},403);
  const ip=request.headers.get('CF-Connecting-IP')||'unknown';
  if(!(await env.SIGNUP_LIMIT.limit({key:'ip:'+ip})).success)return json({ok:false},429);
  if(!request.headers.get('Content-Type')?.startsWith('application/json'))return json({ok:false},415);
  const text=await request.text(); if(text.length>2000)return json({ok:false},413);
  let body;try{body=JSON.parse(text);}catch{return json({ok:false},400);}
  if(body?.website)return json({ok:true});
  const email=typeof body?.email==='string'?body.email.trim().toLowerCase():'';
  if(!validEmail(email)||body.consent!==true)return json({ok:false},400);
  // Rate-limit destination addresses without placing raw addresses in keys.
  const hash=b64(await crypto.subtle.digest('SHA-256',enc.encode(email)));
  if(!(await env.SIGNUP_LIMIT.limit({key:'email:'+hash})).success)return json({ok:false},429);
  const lang=body.language==='de'?'de':'en';
  const token=await issue(email,lang,env);
  const link=HOME+'/api/notifications/confirm?token='+encodeURIComponent(token);
  const subject=lang==='de'?'ZENTRUM MAFIA — Anmeldung bestätigen':'ZENTRUM MAFIA — Confirm your notifications';
  const prompt=lang==='de'?'Bestätige deine Anmeldung für Zugangscodes, Drops und Updates. Der Link ist 30 Minuten gültig.':'Confirm your sign-up for access codes, drops and updates. The link expires in 30 minutes.';
  const ignore=lang==='de'?'Wenn du die Anmeldung nicht angefordert hast, ignoriere diese E-Mail.':'If you did not request this, ignore this email.';
  const r=await resend(env,'/emails','POST',{from:'ZENTRUM MAFIA <notifications@zntrm.xyz>',to:[email],subject,text:`${prompt}\n${link}\n${ignore}`,html:`<div style="font:16px Arial,sans-serif;color:#111;max-width:480px;margin:auto"><h1>ZENTRUM MAFIA</h1><p>${prompt}</p><p><a style="display:inline-block;background:#111;color:#fff;padding:13px 20px;text-decoration:none" href="${esc(link)}">${lang==='de'?'Bestätigen':'Confirm sign-up'}</a></p><p>${ignore}</p></div>`});
  return r.ok?json({ok:true}):json({ok:false},r.status===429?429:502);
}
async function confirm(request,env){
  if(!configured(env))return page('Unavailable','Please try again later.',null,'en',503);
  const url=new URL(request.url);
  let token;
  if(request.method==='GET')token=url.searchParams.get('token');
  else if(request.method==='POST'){
    const origin=request.headers.get('Origin'); if(origin!==url.origin)return page('Unavailable','Please open the link in your email.',null,'en',403);
    const body=await request.text(); if(body.length>2500)return page('Invalid link','Please start again.',null,'en',400);
    token=new URLSearchParams(body).get('token');
  }else return page('Unavailable','Please open the link in your email.',null,'en',405);
  const data=await verify(token,env); if(!data)return page('Link expired or invalid','Please request a new confirmation email.',null,'en',400);
  const de=data.language==='de';
  if(request.method==='GET')return page(de?'Anmeldung bestätigen':'Confirm notifications',de?'Bestätige, dass du E-Mail-Updates von ZENTRUM MAFIA erhalten möchtest.':'Confirm that you want to get email updates from ZENTRUM MAFIA.',token,data.language);
  const existing=await resend(env,'/contacts/'+encodeURIComponent(data.email));
  let r;
  if(existing.ok){
    const contact=await existing.json();
    if(contact.unsubscribed)return page(de?'Abgemeldet':'Unsubscribed',de?'Bitte kontaktiere ZENTRUM über Instagram, um dich erneut anzumelden.':'Please contact ZENTRUM on Instagram to subscribe again.',null,data.language,409);
    r=await resend(env,'/contacts/'+encodeURIComponent(contact.id)+'/segments/'+encodeURIComponent(env.RESEND_SEGMENT_ID),'POST');
  }else if(existing.status===404){
    r=await resend(env,'/contacts','POST',{email:data.email,unsubscribed:false,segments:[{id:env.RESEND_SEGMENT_ID}]});
  }else return page('Unavailable','Please try again later.',null,data.language,502);
  if(!r.ok)return page(de?'Nicht verfügbar':'Unavailable',de?'Bitte versuche es später erneut.':'Please try again later.',null,data.language,502);
  return page(de?'Du bist dabei.':'You’re on the list.',de?'Du erhältst ab jetzt wichtige Updates von ZENTRUM MAFIA.':'You’ll now receive important ZENTRUM MAFIA updates.',null,data.language);
}
export default {async fetch(request,env){
  const path=new URL(request.url).pathname;
  try{
    if(path==='/api/notifications/signup')return await signup(request,env);
    if(path==='/api/notifications/confirm')return await confirm(request,env);
    if(path.startsWith('/api/'))return json({ok:false},404);
    return env.ASSETS.fetch(request);
  }catch{return json({ok:false},500);}
}};
