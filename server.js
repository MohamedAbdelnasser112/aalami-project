const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');

const root = path.resolve(__dirname);
const mime = { '.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.svg':'image/svg+xml','.json':'application/json; charset=utf-8' };
const roles = new Set(['parent','student','teacher','supervisor','admin','developer']);
const publicSignupRoles = new Set(['parent','student','teacher']);
const cookieNames = { session:'aalami_session', csrf:'aalami_csrf' };
const attempts = new Map();
const cookieSecurity=process.env.COOKIE_SECURE==='false'?'SameSite=Lax':'Secure; SameSite=None';

function createPool(){
  if(!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not available');
  const url = new URL(process.env.DATABASE_URL);
  const ssl=process.env.DB_SSL==='false'?undefined:{rejectUnauthorized:true};
  return mysql.createPool({host:url.hostname,port:Number(url.port||3306),user:decodeURIComponent(url.username),password:decodeURIComponent(url.password),database:decodeURIComponent(url.pathname.replace(/^\//,'')),ssl,waitForConnections:true,connectionLimit:10,maxIdle:4,idleTimeout:240000,queueLimit:0});
}
const pool=createPool();
const sha256=(value)=>crypto.createHash('sha256').update(value).digest('hex');
const normalizePhone=(value)=>String(value||'').replace(/[\s().-]/g,'');
const normalizeName=(value)=>String(value||'').trim().toLowerCase();
const cleanText=(value,max=120)=>String(value||'').trim().slice(0,max);
const validPhone=(value)=>/^\+?\d{7,18}$/.test(value);
const passwordOK=(value)=>typeof value==='string'&&value.length>=10&&value.length<=128;
const makeHash=(password)=>{const salt=crypto.randomBytes(16);const key=crypto.scryptSync(password,salt,64);return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`};
const checkHash=(password,stored)=>{try{const [,saltHex,keyHex]=stored.split('$');const actual=crypto.scryptSync(password,Buffer.from(saltHex,'hex'),64);const expected=Buffer.from(keyHex,'hex');return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected)}catch{return false}};

async function ensureSchema(){
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    display_name VARCHAR(120) NOT NULL,
    phone VARCHAR(24) NULL,
    login_name VARCHAR(80) NULL,
    account_role VARCHAR(24) NOT NULL,
    password_hash VARCHAR(180) NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    must_change_password TINYINT(1) NOT NULL DEFAULT 0,
    is_primary_developer TINYINT(1) NOT NULL DEFAULT 0,
    created_by BIGINT UNSIGNED NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_users_phone (phone),
    UNIQUE KEY uq_users_login_name (login_name),
    KEY idx_users_role_active (account_role,is_active)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);
  await pool.query(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash CHAR(64) NOT NULL PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_sessions_user (user_id),
    KEY idx_sessions_expiry (expires_at),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);
}

async function bootstrapDeveloper(){
  const username='admin div-1';
  const [rows]=await pool.execute('SELECT id FROM users WHERE login_name=? LIMIT 1',[username]);
  if(rows.length) return;
  const password=process.env.INITIAL_DEVELOPER_PASSWORD;
  if(!password) throw new Error('Initial developer account is not configured');
  if(!passwordOK(password)) throw new Error('Initial developer password does not meet the minimum length');
  await pool.execute('INSERT INTO users (display_name,login_name,account_role,password_hash,must_change_password,is_primary_developer) VALUES (?,?,?,?,1,1)',[username,username,'developer',makeHash(password)]);
}

function sendJSON(res,status,data,extra={}){
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...extra});
  res.end(JSON.stringify(data));
}
function parseCookies(req){const out={};for(const item of String(req.headers.cookie||'').split(';')){const i=item.indexOf('=');if(i<0)continue;const key=item.slice(0,i).trim();try{out[key]=decodeURIComponent(item.slice(i+1).trim())}catch{out[key]=''}}return out}
function appendCookie(res,cookie){const previous=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',previous?[...[].concat(previous),cookie]:cookie)}
function setCsrfCookie(res,token){appendCookie(res,`${cookieNames.csrf}=${encodeURIComponent(token)}; Path=/; Max-Age=43200; ${cookieSecurity}`)}
function setSessionCookie(res,token){appendCookie(res,`${cookieNames.session}=${encodeURIComponent(token)}; Path=/; Max-Age=43200; HttpOnly; ${cookieSecurity}`)}
function clearSessionCookie(res){appendCookie(res,`${cookieNames.session}=; Path=/; Max-Age=0; HttpOnly; ${cookieSecurity}`)}
function requireCsrf(req){const cookies=parseCookies(req);const supplied=String(req.headers['x-csrf-token']||'');return Boolean(cookies[cookieNames.csrf]&&supplied&&cookies[cookieNames.csrf]===supplied)}
async function readJSON(req){const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>16384)throw Object.assign(new Error('Request too large'),{status:413});chunks.push(chunk)}try{return JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}')}catch{throw Object.assign(new Error('Invalid JSON'),{status:400})}}
function publicUser(row){return {id:Number(row.id),name:row.display_name,phone:row.phone||null,loginName:row.login_name||null,role:row.account_role,mustChangePassword:Boolean(row.must_change_password),isPrimaryDeveloper:Boolean(row.is_primary_developer)}}
async function getCurrentUser(req){const token=parseCookies(req)[cookieNames.session];if(!token)return null;const tokenHash=sha256(token);const [rows]=await pool.execute(`SELECT u.id,u.display_name,u.phone,u.login_name,u.account_role,u.is_active,u.must_change_password,u.is_primary_developer FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>UTC_TIMESTAMP() LIMIT 1`,[tokenHash]);if(!rows.length||!rows[0].is_active)return null;return rows[0]}
async function createSession(userId,res){const token=crypto.randomBytes(32).toString('base64url');await pool.execute('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 12 HOUR))',[sha256(token),userId]);setSessionCookie(res,token)}
async function getUserByLogin(identifier){const name=normalizeName(identifier);const phone=normalizePhone(identifier);const [rows]=await pool.execute('SELECT * FROM users WHERE login_name=? OR phone=? LIMIT 1',[name,phone]);return rows[0]||null}
function rateKey(req,identifier){return sha256(`${req.socket.remoteAddress||'unknown'}:${normalizeName(identifier)}`)}
function limited(key){const now=Date.now();const record=attempts.get(key);if(!record)return false;if(now-record.started>15*60*1000){attempts.delete(key);return false}return record.count>=8}
function failed(key){const now=Date.now();const current=attempts.get(key);if(!current||now-current.started>15*60*1000)attempts.set(key,{started:now,count:1});else current.count+=1;if(attempts.size>5000){for(const [k,v] of attempts)if(now-v.started>15*60*1000)attempts.delete(k)}}
function clearFailures(key){attempts.delete(key)}
function requireRole(user,role){return Boolean(user&&user.account_role===role)}
async function createAccount({name,phone,loginName,role,password,createdBy=null,primary=false,mustChange=false}){
  if(!roles.has(role))throw Object.assign(new Error('نوع الحساب غير صحيح'),{status:400});
  const displayName=cleanText(name,120);if(displayName.length<2)throw Object.assign(new Error('اكتب الاسم كاملًا'),{status:400});
  const normalizedRole=role;
  let normalizedLogin=null;let normalizedPhone=null;
  if(normalizedRole==='developer'){
    normalizedLogin=normalizeName(loginName);if(!/^[a-z0-9][a-z0-9 ._-]{2,79}$/.test(normalizedLogin))throw Object.assign(new Error('اسم حساب المطوّر غير صالح'),{status:400});
    if(phone){normalizedPhone=normalizePhone(phone);if(!validPhone(normalizedPhone))throw Object.assign(new Error('رقم الهاتف غير صالح'),{status:400})}
  }else{
    normalizedPhone=normalizePhone(phone);if(!validPhone(normalizedPhone))throw Object.assign(new Error('اكتب رقم هاتف صحيحًا'),{status:400});
  }
  if(!passwordOK(password))throw Object.assign(new Error('كلمة المرور يجب أن تكون بين 10 و128 حرفًا'),{status:400});
  const [result]=await pool.execute('INSERT INTO users (display_name,phone,login_name,account_role,password_hash,created_by,must_change_password,is_primary_developer) VALUES (?,?,?,?,?,?,?,?)',[displayName,normalizedPhone,normalizedLogin,normalizedRole,makeHash(password),createdBy,mustChange?1:0,primary?1:0]);
  return Number(result.insertId);
}
async function handleApi(req,res,url){
  const {pathname}=url;
  if(req.method==='GET'&&pathname==='/api/auth/csrf'){
    let token=parseCookies(req)[cookieNames.csrf];if(!/^[A-Za-z0-9_-]{32,}$/.test(token||'')){token=crypto.randomBytes(32).toString('base64url');setCsrfCookie(res,token)}
    return sendJSON(res,200,{csrfToken:token});
  }
  if(pathname.startsWith('/api/')&&['POST','PATCH','PUT','DELETE'].includes(req.method)&&!requireCsrf(req))return sendJSON(res,403,{error:'انتهت صلاحية الطلب؛ حدّث الصفحة وحاول مجددًا.'});
  if(req.method==='GET'&&pathname==='/api/auth/me'){
    const user=await getCurrentUser(req);return sendJSON(res,200,{authenticated:Boolean(user),user:user?publicUser(user):null});
  }
  if(req.method==='POST'&&pathname==='/api/auth/login'){
    const body=await readJSON(req);const identifier=cleanText(body.identifier,120);const password=body.password;
    if(!identifier||typeof password!=='string')return sendJSON(res,400,{error:'اكتب بيانات الدخول.'});
    const key=rateKey(req,identifier);if(limited(key))return sendJSON(res,429,{error:'محاولات كثيرة. انتظر 15 دقيقة ثم حاول مرة أخرى.'});
    const user=await getUserByLogin(identifier);
    if(!user||!user.is_active||!checkHash(password,user.password_hash)){failed(key);return sendJSON(res,401,{error:'بيانات الدخول غير صحيحة أو الحساب غير مفعّل.'})}
    clearFailures(key);await createSession(user.id,res);return sendJSON(res,200,{authenticated:true,user:publicUser(user)});
  }
  if(req.method==='POST'&&pathname==='/api/auth/register'){
    const body=await readJSON(req);const role=String(body.role||'');
    if(!publicSignupRoles.has(role))return sendJSON(res,403,{error:'إنشاء هذا النوع من الحسابات يتم من لوحة المطوّر.'});
    let id;try{id=await createAccount({name:body.name,phone:body.phone,role,password:body.password})}catch(error){if(error.code==='ER_DUP_ENTRY')return sendJSON(res,409,{error:'رقم الهاتف مسجل بالفعل.'});throw error}
    const [rows]=await pool.execute('SELECT * FROM users WHERE id=?',[id]);await createSession(id,res);return sendJSON(res,201,{authenticated:true,user:publicUser(rows[0])});
  }
  if(req.method==='POST'&&pathname==='/api/auth/password'){
    const user=await getCurrentUser(req);if(!user)return sendJSON(res,401,{error:'سجّل الدخول أولًا.'});const body=await readJSON(req);
    const [rows]=await pool.execute('SELECT password_hash FROM users WHERE id=?',[user.id]);if(!rows.length||!checkHash(body.currentPassword,rows[0].password_hash))return sendJSON(res,401,{error:'كلمة المرور الحالية غير صحيحة.'});
    if(!passwordOK(body.newPassword))return sendJSON(res,400,{error:'كلمة المرور الجديدة يجب أن تكون بين 10 و128 حرفًا.'});
    await pool.execute('UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?',[makeHash(body.newPassword),user.id]);
    const refreshed=await getCurrentUser(req);return sendJSON(res,200,{user:publicUser({...refreshed,must_change_password:0})});
  }
  if(req.method==='POST'&&pathname==='/api/auth/logout'){
    const token=parseCookies(req)[cookieNames.session];if(token)await pool.execute('DELETE FROM sessions WHERE token_hash=?',[sha256(token)]);clearSessionCookie(res);return sendJSON(res,200,{ok:true});
  }
  if(pathname==='/api/dev/users'&&req.method==='GET'){
    const user=await getCurrentUser(req);if(!requireRole(user,'developer'))return sendJSON(res,403,{error:'هذه الصفحة مخصصة للمطوّر.'});
    const [rows]=await pool.execute('SELECT id,display_name,phone,login_name,account_role,is_active,is_primary_developer,created_at FROM users ORDER BY created_at DESC LIMIT 500');
    return sendJSON(res,200,{users:rows.map(r=>({id:Number(r.id),name:r.display_name,phone:r.phone,loginName:r.login_name,role:r.account_role,active:Boolean(r.is_active),primary:Boolean(r.is_primary_developer),createdAt:r.created_at}))});
  }
  if(pathname==='/api/dev/users'&&req.method==='POST'){
    const current=await getCurrentUser(req);if(!requireRole(current,'developer'))return sendJSON(res,403,{error:'هذه العملية مخصصة للمطوّر.'});const body=await readJSON(req);
    let id;try{id=await createAccount({name:body.name,phone:body.phone,loginName:body.loginName,role:body.role,password:body.password,createdBy:current.id})}catch(error){if(error.code==='ER_DUP_ENTRY')return sendJSON(res,409,{error:'رقم الهاتف أو اسم الدخول مسجل من قبل.'});throw error}
    const [rows]=await pool.execute('SELECT id,display_name,phone,login_name,account_role,is_active,is_primary_developer,created_at FROM users WHERE id=?',[id]);const r=rows[0];return sendJSON(res,201,{user:{id:Number(r.id),name:r.display_name,phone:r.phone,loginName:r.login_name,role:r.account_role,active:Boolean(r.is_active),primary:Boolean(r.is_primary_developer),createdAt:r.created_at}});
  }
  const statusMatch=pathname.match(/^\/api\/dev\/users\/(\d+)\/active$/);
  if(statusMatch&&req.method==='PATCH'){
    const current=await getCurrentUser(req);if(!requireRole(current,'developer'))return sendJSON(res,403,{error:'هذه العملية مخصصة للمطوّر.'});const id=Number(statusMatch[1]);const body=await readJSON(req);const active=Boolean(body.active);
    const [rows]=await pool.execute('SELECT id,is_primary_developer FROM users WHERE id=?',[id]);if(!rows.length)return sendJSON(res,404,{error:'الحساب غير موجود.'});if(rows[0].is_primary_developer||Number(current.id)===id)return sendJSON(res,403,{error:'لا يمكن تعطيل حساب المطوّر الرئيسي أو الحساب المستخدم حاليًا.'});
    await pool.execute('UPDATE users SET is_active=? WHERE id=?',[active?1:0,id]);if(!active)await pool.execute('DELETE FROM sessions WHERE user_id=?',[id]);return sendJSON(res,200,{ok:true,active});
  }
  if(pathname.startsWith('/api/'))return sendJSON(res,404,{error:'المسار غير موجود.'});
  return false;
}

async function serve(req,res){
  const url=new URL(req.url,'http://localhost');
  try{
    if(url.pathname.startsWith('/api/')){const handled=await handleApi(req,res,url);if(handled!==false)return;}
    if(url.pathname==='/portal/parent'||url.pathname==='/portal/teacher'||url.pathname==='/portal/supervisor'||url.pathname==='/portal/developer'||url.pathname==='/portal/admin'){
      res.writeHead(302,{Location:'/accounts'}).end();return;
    }
    let relative=url.pathname==='/'?'index.html':url.pathname==='/accounts'||url.pathname==='/accounts/'?'accounts.html':url.pathname.slice(1);
    if(relative==='manus-routes.json')relative='public/manus-routes.json';
    const resolved=path.resolve(root,relative);if(!resolved.startsWith(`${root}${path.sep}`)){res.writeHead(403).end('Forbidden');return}
    fs.readFile(resolved,(error,data)=>{if(error){res.writeHead(error.code==='ENOENT'?404:500,{'Content-Type':'text/plain; charset=utf-8'});res.end(error.code==='ENOENT'?'Not found':'Server error');return}res.writeHead(200,{'Content-Type':mime[path.extname(resolved)]||'application/octet-stream','X-Content-Type-Options':'nosniff'});res.end(data)});
  }catch(error){const status=error.status||500;if(status>=500)console.error('Request failed:',error.code||'server_error');if(!res.headersSent)sendJSON(res,status,{error:status>=500?'حدث خطأ في الخادم. حاول لاحقًا.':error.message});else res.end()}
}

async function start(){
  await ensureSchema();
  await bootstrapDeveloper();
  http.createServer(serve).listen(Number(process.env.PORT)||3000,'0.0.0.0',()=>console.log(`علمني authentication server is listening on port ${Number(process.env.PORT)||3000}`));
}
start().catch(error=>{console.error('Startup failed:',error.code||'database_or_bootstrap_error');process.exit(1)});
