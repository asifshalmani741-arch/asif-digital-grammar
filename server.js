// ASIF DIGITAL GRAMMAR — owner-controlled access server
// Node.js 20+. Keep .env private. Use HTTPS in production.
const express=require('express');
const helmet=require('helmet');
const rateLimit=require('express-rate-limit');
const bcrypt=require('bcryptjs');
const jwt=require('jsonwebtoken');
const Database=require('better-sqlite3');
const crypto=require('crypto');
const fs=require('fs');
const path=require('path');
require('dotenv').config();

const app=express();
const PORT=process.env.PORT||3000;
const SECRET=process.env.JWT_SECRET;
if(!SECRET||SECRET.length<32) throw new Error('Set a random JWT_SECRET of at least 32 characters in .env');
if(!process.env.ADMIN_EMAIL||!process.env.ADMIN_PASSWORD||process.env.ADMIN_PASSWORD.length<12) throw new Error('Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 12 characters) in .env');

app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'20kb'}));
app.use((req,res,next)=>{res.setHeader('Cache-Control','no-store');next()});
const db=new Database(process.env.DB_PATH||path.join(__dirname,'asif.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'student',status TEXT NOT NULL DEFAULT 'active',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invites(code_hash TEXT PRIMARY KEY,created_at TEXT NOT NULL,used_at TEXT);
CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT NOT NULL,kind TEXT NOT NULL,level INTEGER NOT NULL,score INTEGER NOT NULL,total INTEGER NOT NULL,created_at TEXT NOT NULL);
`);
const now=()=>new Date().toISOString();
const adminEmail=process.env.ADMIN_EMAIL.toLowerCase();
let admin=db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail);
if(!admin){db.prepare('INSERT INTO users(id,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?)').run(crypto.randomUUID(),adminEmail,bcrypt.hashSync(process.env.ADMIN_PASSWORD,12),'admin','active',now());console.log('Admin account created:',adminEmail)}
const publicDir=path.join(__dirname,'..','public');
app.use(express.static(publicDir,{index:false,etag:false,lastModified:false,setHeaders:(res)=>res.setHeader('Cache-Control','no-store')}));
const loginLimiter=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false});
function auth(req,res,next){try{let token=req.cookies?.asif_session||req.headers.authorization?.replace(/^Bearer /,'');if(!token){const h=req.headers.cookie||'';const m=h.match(/(?:^|;\s*)asif_session=([^;]+)/);token=m?decodeURIComponent(m[1]):null}if(!token)return res.status(401).json({error:'Unauthorized'});const p=jwt.verify(token,SECRET);const u=db.prepare('SELECT id,email,role,status FROM users WHERE id=?').get(p.sub);if(!u||u.status!=='active')return res.status(401).json({error:'Access revoked'});req.user=u;next()}catch(e){return res.status(401).json({error:'Unauthorized'})}}
function adminOnly(req,res,next){if(req.user.role!=='admin')return res.status(403).json({error:'Admin only'});next()}
app.post('/api/login',loginLimiter,(req,res)=>{const email=String(req.body.email||'').trim().toLowerCase(),password=String(req.body.password||'');const u=db.prepare('SELECT * FROM users WHERE email=?').get(email);if(!u||u.status!=='active'||!bcrypt.compareSync(password,u.password_hash))return res.status(401).json({error:'ای میل یا پاس ورڈ درست نہیں، یا اکاؤنٹ فعال نہیں۔'});const token=jwt.sign({sub:u.id},SECRET,{expiresIn:'12h',issuer:'asif-digital-grammar'});res.setHeader('Set-Cookie',`asif_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${process.env.NODE_ENV==='production'?'; Secure':''}`);res.json({ok:true})});
app.post('/api/logout',(req,res)=>{res.setHeader('Set-Cookie','asif_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');res.json({ok:true})});
app.get('/api/me',auth,(req,res)=>res.json({user:req.user}));
app.get('/api/content',auth,(req,res)=>{const data=JSON.parse(fs.readFileSync(path.join(__dirname,'content.json'),'utf8'));res.json(data)});
app.post('/api/result',auth,(req,res)=>{const {kind,level,score,total}=req.body;if(!['level','final'].includes(kind)||!Number.isInteger(score)||!Number.isInteger(total)||score<0||total<1||score>total||!Number.isInteger(level))return res.status(400).json({error:'Invalid result'});db.prepare('INSERT INTO results(user_id,kind,level,score,total,created_at) VALUES(?,?,?,?,?,?)').run(req.user.id,kind,level,score,total,now());res.json({ok:true})});
app.post('/api/admin/invite',auth,adminOnly,(req,res)=>{const code=crypto.randomBytes(6).toString('hex').toUpperCase();const hash=crypto.createHash('sha256').update(code).digest('hex');db.prepare('INSERT INTO invites(code_hash,created_at) VALUES(?,?)').run(hash,now());res.json({code})});
app.post('/api/register',loginLimiter,(req,res)=>{const email=String(req.body.email||'').trim().toLowerCase(),password=String(req.body.password||''),code=String(req.body.code||'').trim().toUpperCase();if(!email.includes('@')||password.length<10||!code)return res.status(400).json({error:'درست ای میل، کم از کم 10 حروف کا پاس ورڈ اور اجازت کوڈ درکار ہے۔'});const hash=crypto.createHash('sha256').update(code).digest('hex');const invite=db.prepare('SELECT * FROM invites WHERE code_hash=? AND used_at IS NULL').get(hash);if(!invite)return res.status(403).json({error:'اجازت کوڈ غلط یا پہلے استعمال ہو چکا ہے۔'});if(db.prepare('SELECT id FROM users WHERE email=?').get(email))return res.status(409).json({error:'اس ای میل کا اکاؤنٹ پہلے سے موجود ہے۔'});const create=db.transaction(()=>{db.prepare('UPDATE invites SET used_at=? WHERE code_hash=? AND used_at IS NULL').run(now(),hash);db.prepare('INSERT INTO users(id,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?)').run(crypto.randomUUID(),email,bcrypt.hashSync(password,12),'student','active',now())});create();res.json({ok:true,message:'اکاؤنٹ بن گیا۔ اب لاگ اِن کریں۔'})});
app.get('/api/admin/users',auth,adminOnly,(req,res)=>{const users=db.prepare('SELECT id,email,role,status,created_at FROM users ORDER BY created_at DESC').all();res.json({users})});
app.post('/api/admin/revoke',auth,adminOnly,(req,res)=>{const id=String(req.body.userId||'');const u=db.prepare('SELECT role FROM users WHERE id=?').get(id);if(!u||u.role==='admin')return res.status(400).json({error:'یہ اکاؤنٹ منسوخ نہیں کیا جا سکتا۔'});db.prepare("UPDATE users SET status='revoked' WHERE id=?").run(id);res.json({ok:true})});
app.get('*',(req,res)=>res.sendFile(path.join(publicDir,'index.html')));
app.listen(PORT,()=>console.log(`ASIF DIGITAL GRAMMAR listening on ${PORT}`));
