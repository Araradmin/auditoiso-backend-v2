
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const pdfGenerator = require('./utils/pdfGenerator');

const app = express();
app.use(express.json());
const FRONTEND_URL = process.env.FRONTEND_URL || '*';
app.use(cors({ origin: FRONTEND_URL === '*' ? true : FRONTEND_URL }));

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'jwt_dev_secret';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const USERS_PATH = path.join(DATA_DIR, 'users.json');
const AUDITS_PATH = path.join(DATA_DIR, 'audits.json');
const CHECKLISTS_PATH = path.join(DATA_DIR, 'checklists.json');

function readJson(p, fallback){ try{ return JSON.parse(fs.readFileSync(p, 'utf8')); } catch{ return fallback; } }
function writeJson(p, data){ fs.writeFileSync(p, JSON.stringify(data, null, 2), 'utf8'); }

// Ensure files
if (!fs.existsSync(USERS_PATH)) writeJson(USERS_PATH, { users: [] });
if (!fs.existsSync(AUDITS_PATH)) writeJson(AUDITS_PATH, { audits: [] });
if (!fs.existsSync(CHECKLISTS_PATH)) writeJson(CHECKLISTS_PATH, { checklists: [] });

// Ensure default admin
(function ensureAdmin(){
  const data = readJson(USERS_PATH, { users: [] });
  let admin = data.users.find(u=>u.email==='admin@example.com');
  if (!admin){
    admin = { id:'u-1', name:'Admin', email:'admin@example.com', passwordHash:bcrypt.hashSync('password',10), role:'admin' };
    data.users.push(admin); writeJson(USERS_PATH, data);
    console.log('Admin creado admin@example.com / password');
  } else if (!admin.passwordHash){
    admin.passwordHash = bcrypt.hashSync('password',10); writeJson(USERS_PATH, data);
  }
})();

// Auth middlewares
function auth(req,res,next){
  const h=req.headers.authorization; if(!h) return res.status(401).json({error:'No token'});
  const t=h.split(' ')[1];
  try{ const p=jwt.verify(t, JWT_SECRET); req.user=p; next(); }
  catch{ return res.status(401).json({error:'Token inválido'}); }
}
function isAdmin(req,res,next){
  const data = readJson(USERS_PATH, { users: [] });
  const u = data.users.find(x=>x.id===req.user.userId);
  if (!u || u.role!=='admin') return res.status(403).json({error:'Solo admin'});
  next();
}

app.get('/health', (_req,res)=>res.json({ok:true}));

// AUTH
app.post('/api/auth/login', (req,res)=>{
  const { email, password } = req.body;
  const users = readJson(USERS_PATH, { users: [] }).users || [];
  const u = users.find(x=>x.email===email);
  if (!u) return res.status(400).json({error:'Credenciales inválidas'});
  if (!bcrypt.compareSync(password, u.passwordHash||'')) return res.status(400).json({error:'Credenciales inválidas'});
  const token = jwt.sign({ userId: u.id, role: u.role }, JWT_SECRET, { expiresIn:'8h' });
  res.json({ token, user: { id:u.id, name:u.name, email:u.email, role:u.role } });
});

app.post('/api/auth/signup', (req,res)=>{
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({error:'Datos incompletos'});
  const data = readJson(USERS_PATH, { users: [] }); const users = data.users||[];
  if (users.find(x=>x.email===email)) return res.status(400).json({error:'Usuario ya existe'});
  const user = { id:'u-'+Date.now(), name, email, passwordHash:bcrypt.hashSync(password,10), role:'user' };
  users.push(user); data.users = users; writeJson(USERS_PATH, data);
  res.status(201).json({ message:'Usuario creado' });
});

// ADMIN: listar usuarios, cambiar rol
app.get('/api/auth/users', auth, isAdmin, (req,res)=>{
  const users = readJson(USERS_PATH, { users: [] }).users || [];
  res.json(users.map(u=>({ id:u.id, name:u.name, email:u.email, role:u.role })));
});
app.patch('/api/auth/users/:id/role', auth, isAdmin, (req,res)=>{
  const { id } = req.params; const { role } = req.body;
  if (!['admin','user'].includes(role)) return res.status(400).json({error:'Rol inválido'});
  const data = readJson(USERS_PATH, { users: [] }); const users=data.users||[];
  const u = users.find(x=>x.id===id); if (!u) return res.status(404).json({error:'No encontrado'});
  u.role = role; writeJson(USERS_PATH, data); res.json({ message:'Rol actualizado' });
});

// CHECKLISTS
app.get('/api/checklists/defaults', (_req,res)=>{
  let data = readJson(CHECKLISTS_PATH, { checklists: [] });
  res.json(data.checklists || []);
});

// AUDITS
app.get('/api/audits', auth, (req,res)=>{
  const all = readJson(AUDITS_PATH, { audits: [] }).audits || [];
  const users = readJson(USERS_PATH, { users: [] }).users || [];
  const me = users.find(u=>u.id===req.user.userId);
  let list = all;
  if (!me || me.role!=='admin'){
    list = all.filter(a=>a.createdBy===req.user.userId);
  }
  res.json(list.sort((a,b)=> new Date(b.createdAt) - new Date(a.createdAt)));
});

app.post('/api/audits', auth, (req,res)=>{
  const { name, standard, checklist, score, notes, auditor } = req.body;
  const data = readJson(AUDITS_PATH, { audits: [] }); const audits = data.audits || [];
  const id = 'a-'+Date.now(); const createdAt = new Date().toISOString();
  const audit = { _id:id, id, name, standard, checklist, score, notes:notes||'', auditor:auditor||'', createdAtAudit:createdAt, createdAt, createdBy:req.user.userId };
  audits.unshift(audit); data.audits = audits; writeJson(AUDITS_PATH, data);
  res.status(201).json(audit);
});

// ADMIN: listar todas y borrar
app.get('/api/admin/audits', auth, isAdmin, (req,res)=>{
  const all = readJson(AUDITS_PATH, { audits: [] }).audits || [];
  res.json(all.sort((a,b)=> new Date(b.createdAt) - new Date(a.createdAt)));
});
app.delete('/api/admin/audits/:id', auth, isAdmin, (req,res)=>{
  const { id } = req.params;
  const data = readJson(AUDITS_PATH, { audits: [] }); let audits = data.audits || [];
  const prevLen = audits.length;
  audits = audits.filter(a=> (a._id||a.id) !== id);
  data.audits = audits; writeJson(AUDITS_PATH, data);
  if (audits.length === prevLen) return res.status(404).json({error:'No encontrado'});
  res.json({ message:'Auditoría eliminada' });
});

// REPORT
app.get('/api/reports/:id/pdf', auth, async (req,res)=>{
  const { id } = req.params;
  const audits = readJson(AUDITS_PATH, { audits: [] }).audits || [];
  const a = audits.find(x=>(x._id||x.id)===id);
  if (!a) return res.status(404).json({error:'No encontrado'});
  try{
    const buffer = await pdfGenerator(a);
    res.setHeader('Content-Type','application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${a.name||'informe'}.pdf"`);
    res.send(buffer);
  }catch(e){ res.status(500).json({error:'Error generando PDF'}); }
});

app.listen(PORT, ()=>console.log(`AuditoIso backend v2 en http://localhost:${PORT}`));
