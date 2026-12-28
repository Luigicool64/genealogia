import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import db from './database.js';

const app = express();
const PORT = Number(process.env.PORT || 3000);
if (process.env.NODE_ENV === 'production' && !process.env.JWT_SECRET) {\n  throw new Error('JWT_SECRET doit être défini en production');\n}\nconst JWT_SECRET = process.env.JWT_SECRET || 'development-secret-change-me';
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173' }));
app.use(express.json({ limit: '2mb' }));
app.use(morgan('dev'));

const asyncRoute = (fn) => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const auth = (req,res,next) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Authentification requise' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Jeton invalide ou expiré' }); }
};
const ownsTree = (treeId,userId) => db.prepare('SELECT id FROM trees WHERE id=? AND owner_id=?').get(treeId,userId);

app.get('/api/v1/health', (_req,res) => res.json({ status:'ok', database:'connected', timestamp:new Date().toISOString() }));

app.post('/api/v1/auth/register', (req,res) => {
  const { email, password, displayName } = req.body || {};
  if (!email || !/^\S+@\S+\.\S+$/.test(email) || !password || password.length < 10 || !displayName?.trim())
    return res.status(400).json({ error:'Email, nom et mot de passe (10 caractères minimum) requis' });
  try {
    const result = db.prepare('INSERT INTO users(email,password_hash,display_name) VALUES(?,?,?)')
      .run(email.toLowerCase().trim(), bcrypt.hashSync(password,12), displayName.trim());
    const user = { id:Number(result.lastInsertRowid), email:email.toLowerCase().trim(), displayName:displayName.trim() };
    res.status(201).json({ user, token:jwt.sign(user,JWT_SECRET,{expiresIn:'7d'}) });
  } catch (e) { if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({error:'Adresse email déjà utilisée'}); throw e; }
});
app.post('/api/v1/auth/login', (req,res) => {
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(String(req.body?.email || '').toLowerCase().trim());
  if (!user || !bcrypt.compareSync(req.body?.password || '',user.password_hash)) return res.status(401).json({error:'Identifiants incorrects'});
  const payload = {id:user.id,email:user.email,displayName:user.display_name,role:user.role};
  res.json({user:payload,token:jwt.sign(payload,JWT_SECRET,{expiresIn:'7d'})});
});
app.get('/api/v1/me',auth,(req,res)=>res.json({user:req.user}));

app.get('/api/v1/trees',auth,(req,res)=>res.json(db.prepare('SELECT * FROM trees WHERE owner_id=? ORDER BY created_at DESC').all(req.user.id)));
app.post('/api/v1/trees',auth,(req,res)=>{
  const {name,description='',visibility='private'}=req.body||{};
  if(!name?.trim()) return res.status(400).json({error:'Le nom de l’arbre est obligatoire'});
  if(!['private','shared','public'].includes(visibility)) return res.status(400).json({error:'Visibilité invalide'});
  const r=db.prepare('INSERT INTO trees(owner_id,name,description,visibility) VALUES(?,?,?,?)').run(req.user.id,name.trim(),description,visibility);
  res.status(201).json(db.prepare('SELECT * FROM trees WHERE id=?').get(r.lastInsertRowid));
});
app.get('/api/v1/trees/:treeId/people',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  res.json(db.prepare('SELECT * FROM people WHERE tree_id=? ORDER BY last_name,first_name').all(req.params.treeId));
});
app.post('/api/v1/trees/:treeId/people',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const p=req.body||{};
  if(!p.first_name?.trim()||!p.last_name?.trim()) return res.status(400).json({error:'Prénom et nom obligatoires'});
  const r=db.prepare(`INSERT INTO people(tree_id,first_name,last_name,birth_date,birth_place,death_date,death_place,gender,biography,photo_url)
    VALUES(?,?,?,?,?,?,?,?,?,?)`).run(req.params.treeId,p.first_name.trim(),p.last_name.trim(),p.birth_date||null,p.birth_place||null,p.death_date||null,p.death_place||null,p.gender||'unknown',p.biography||'',p.photo_url||null);
  res.status(201).json(db.prepare('SELECT * FROM people WHERE id=?').get(r.lastInsertRowid));
});
app.put('/api/v1/trees/:treeId/people/:personId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const p=req.body||{};
  const existing=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(req.params.personId,req.params.treeId);
  if(!existing) return res.status(404).json({error:'Personne introuvable'});
  const fields=['first_name','last_name','birth_date','birth_place','death_date','death_place','gender','biography','photo_url'];
  const values=fields.map(k=>p[k]===undefined?existing[k]:p[k]);
  db.prepare(`UPDATE people SET ${fields.map(k=>k+'=?').join(',')},updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?`).run(...values,req.params.personId,req.params.treeId);
  res.json(db.prepare('SELECT * FROM people WHERE id=?').get(req.params.personId));
});
app.delete('/api/v1/trees/:treeId/people/:personId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const r=db.prepare('DELETE FROM people WHERE id=? AND tree_id=?').run(req.params.personId,req.params.treeId);
  if(!r.changes) return res.status(404).json({error:'Personne introuvable'});
  res.status(204).end();
});
app.get('/api/v1/trees/:treeId/relationships',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  res.json(db.prepare(`SELECT r.*,p.first_name,p.last_name,rp.first_name AS related_first_name,rp.last_name AS related_last_name
    FROM relationships r JOIN people p ON p.id=r.person_id JOIN people rp ON rp.id=r.related_person_id WHERE r.tree_id=?`).all(req.params.treeId));
});
app.post('/api/v1/trees/:treeId/relationships',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const {person_id,related_person_id,relationship_type,start_date,end_date,notes=''}=req.body||{};
  if(!['parent','spouse'].includes(relationship_type)||!person_id||!related_person_id||person_id===related_person_id) return res.status(400).json({error:'Lien familial invalide'});
  const count=db.prepare('SELECT COUNT(*) AS n FROM people WHERE tree_id=? AND id IN (?,?)').get(req.params.treeId,person_id,related_person_id).n;
  if(count!==2) return res.status(400).json({error:'Les deux personnes doivent appartenir à cet arbre'});
  const r=db.prepare('INSERT INTO relationships(tree_id,person_id,related_person_id,relationship_type,start_date,end_date,notes) VALUES(?,?,?,?,?,?,?)').run(req.params.treeId,person_id,related_person_id,relationship_type,start_date||null,end_date||null,notes);
  res.status(201).json(db.prepare('SELECT * FROM relationships WHERE id=?').get(r.lastInsertRowid));
});
app.get('/api/v1/trees/:treeId/sources',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  res.json(db.prepare('SELECT * FROM sources WHERE tree_id=? ORDER BY created_at DESC').all(req.params.treeId));
});
app.post('/api/v1/trees/:treeId/sources',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const s=req.body||{};
  if(!s.title?.trim()) return res.status(400).json({error:'Titre de la source obligatoire'});
  if(s.person_id&&!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(s.person_id,req.params.treeId)) return res.status(400).json({error:'Personne inconnue dans cet arbre'});
  const r=db.prepare('INSERT INTO sources(tree_id,person_id,title,source_type,repository,url,reference,notes) VALUES(?,?,?,?,?,?,?,?)').run(req.params.treeId,s.person_id||null,s.title.trim(),s.source_type||'other',s.repository||null,s.url||null,s.reference||null,s.notes||'');
  res.status(201).json(db.prepare('SELECT * FROM sources WHERE id=?').get(r.lastInsertRowid));
});
app.use((err,_req,res,_next)=>{ console.error(err); res.status(500).json({error:'Erreur interne du serveur'}); });
app.listen(PORT,()=>console.log(`Genealogia API disponible sur http://localhost:${PORT}`));
