import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import db from './database.js';

const app = express();
const PORT = Number(process.env.PORT || 3000);
const archiveDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../data/uploads');
fs.mkdirSync(archiveDir, { recursive: true });

// Le bloc de configuration JWT doit rester sur plusieurs lignes (pas de \n littéraux).
if (process.env.NODE_ENV === 'production' && !process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET doit être défini en production');
}
const JWT_SECRET = process.env.JWT_SECRET || 'development-secret-change-me';
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173' }));
app.use(express.json({ limit: '60mb' }));
app.use(morgan('dev'));

const auth = (req,res,next) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Authentification requise' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Jeton invalide ou expiré' }); }
};
const ownsTree = (treeId,userId) => db.prepare('SELECT id FROM trees WHERE id=? AND owner_id=?').get(treeId,userId);
const historicalPlaceBelongsToTree=(placeId,treeId)=>!placeId||!!db.prepare('SELECT id FROM historical_places WHERE id=? AND tree_id=?').get(Number(placeId),Number(treeId));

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
  if(!historicalPlaceBelongsToTree(p.birth_historical_place_id,req.params.treeId)||!historicalPlaceBelongsToTree(p.death_historical_place_id,req.params.treeId))return res.status(400).json({error:'Le lieu historique doit appartenir à cet arbre'});
  const r=db.prepare(`INSERT INTO people(tree_id,first_name,second_name,third_name,last_name,marital_name,birth_date,birth_place,death_date,death_place,gender,biography,photo_url,birth_historical_place_id,death_historical_place_id)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(req.params.treeId,p.first_name.trim(),String(p.second_name||'').trim(),String(p.third_name||'').trim(),p.last_name.trim(),String(p.marital_name||'').trim(),p.birth_date||null,p.birth_place||null,p.death_date||null,p.death_place||null,p.gender||'unknown',p.biography||'',p.photo_url||null,p.birth_historical_place_id||null,p.death_historical_place_id||null);
  res.status(201).json(db.prepare('SELECT * FROM people WHERE id=?').get(r.lastInsertRowid));
});
app.post('/api/v1/trees/:treeId/people/import-csv',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const rows=req.body?.people;
  if(!Array.isArray(rows)||rows.length===0)return res.status(400).json({error:'Aucune personne à importer'});
  if(rows.length>10000)return res.status(413).json({error:'10 000 personnes maximum par import'});
  const normalize=value=>String(value??'').trim().normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLocaleLowerCase('fr');
  const existing=db.prepare('SELECT * FROM people WHERE tree_id=?').all(treeId);
  const duplicateKey=p=>[normalize(p.first_name),normalize(p.second_name),normalize(p.third_name),normalize(p.last_name),String(p.birth_date||'').trim()].join('|');
  const existingByKey=new Map();
  for(const person of existing){const key=duplicateKey(person);if(person.birth_date)existingByKey.set(key,person.id)}
  const idMap=new Map(),created=[],pendingLinks=[];
  const allowedFields=['first_name','second_name','third_name','last_name','marital_name','gender','birth_date','birth_place','death_date','death_place','biography'];
  const selectedFields=Array.isArray(req.body?.selected_fields)?req.body.selected_fields.filter(field=>allowedFields.includes(field)):allowedFields;
  const duplicateMode=req.body?.duplicate_mode==='update'?'update':'skip';
  let skipped=0,updated=0,invalid=0,linksCreated=0;
  try{
    db.exec('BEGIN');
    const insertPerson=db.prepare('INSERT INTO people(tree_id,first_name,second_name,third_name,last_name,marital_name,birth_date,birth_place,death_date,death_place,gender,biography) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)');
    for(const row of rows){
      const first=String(row.first_name||'').trim(),last=String(row.last_name||'').trim();
      if(!first||!last){invalid++;continue}
      const person={first_name:first,second_name:String(row.second_name||'').trim(),third_name:String(row.third_name||'').trim(),last_name:last,birth_date:String(row.birth_date||'').trim()};
      const key=duplicateKey(person);
      const duplicate=person.birth_date?existingByKey.get(key):null;
      if(duplicate){
        if(row.source_id!==undefined)idMap.set(String(row.source_id),duplicate);
        if(duplicateMode==='update'){
          const current=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(duplicate,treeId);
          const values={first_name:first,second_name:person.second_name,third_name:person.third_name,last_name:last,marital_name:String(row.marital_name||'').trim(),gender:['male','female','other','unknown'].includes(row.gender)?row.gender:'unknown',birth_date:person.birth_date||null,birth_place:row.birth_place||null,death_date:row.death_date||null,death_place:row.death_place||null,biography:row.biography||''};
          const changed=selectedFields.filter(field=>String(current[field]??'')!==String(values[field]??''));
          if(changed.length){
            const before=Object.fromEntries(allowedFields.map(field=>[field,current[field]]));
            db.prepare('UPDATE people SET '+changed.map(field=>field+'=?').join(',')+',updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?').run(...changed.map(field=>values[field]),duplicate,treeId);
            const after=db.prepare('SELECT * FROM people WHERE id=?').get(duplicate);
            db.prepare('INSERT INTO person_change_history(tree_id,person_id,changed_by,changed_fields,before_data,after_data) VALUES(?,?,?,?,?,?)').run(treeId,duplicate,req.user.id,JSON.stringify(changed),JSON.stringify(before),JSON.stringify(Object.fromEntries(allowedFields.map(field=>[field,after[field]]))));
            updated++;
          }
        }else skipped++;
        pendingLinks.push({id:duplicate,row});continue
      }
      const gender=['male','female','other','unknown'].includes(row.gender)?row.gender:'unknown';
      const result=insertPerson.run(treeId,first,person.second_name,person.third_name,last,String(row.marital_name||'').trim(),person.birth_date||null,row.birth_place||null,row.death_date||null,row.death_place||null,gender,row.biography||'');
      const id=Number(result.lastInsertRowid);
      if(row.source_id!==undefined)idMap.set(String(row.source_id),id);
      existingByKey.set(key,id);created.push(id);
      pendingLinks.push({id,row});
    }
    const addLink=db.prepare('INSERT OR IGNORE INTO relationships(tree_id,person_id,related_person_id,relationship_type,start_date,end_date,notes) VALUES(?,?,?,?,?,?,?)');
    for(const {id,row} of pendingLinks){
      const parentIds=Array.isArray(row.parent_ids)?row.parent_ids:[];
      const spouseIds=Array.isArray(row.spouse_ids)?row.spouse_ids:[];
      for(const sourceId of parentIds){const parentId=idMap.get(String(sourceId));if(parentId&&parentId!==id){const result=addLink.run(treeId,parentId,id,'parent',null,null,'Import CSV');linksCreated+=result.changes}}
      for(const sourceId of spouseIds){const spouseId=idMap.get(String(sourceId));if(spouseId&&spouseId!==id){const low=Math.min(id,spouseId),high=Math.max(id,spouseId);const result=addLink.run(treeId,low,high,'spouse',null,null,'Import CSV');linksCreated+=result.changes}}
    }
    db.exec('COMMIT');
    res.status(201).json({message:'Import CSV terminé',created:created.length,updated,duplicates_skipped:skipped,invalid_rows:invalid,relationships_created:linksCreated});
  }catch(error){try{db.exec('ROLLBACK')}catch{};throw error}
});

app.get('/api/v1/trees/:treeId/duplicate-candidates',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const people=db.prepare('SELECT id,first_name,second_name,third_name,last_name,marital_name,gender,birth_date,birth_place,death_date,death_place FROM people WHERE tree_id=? ORDER BY id').all(treeId);
  if(people.length>5000)return res.status(413).json({error:'Cet arbre dépasse 5 000 personnes. Réduisez temporairement le périmètre avant cette analyse.'});
  const normalize=value=>String(value??'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLocaleLowerCase('fr').replace(/[^a-z0-9]/g,'');
  const year=value=>{const match=String(value||'').match(/\b(?:1[0-9]{3}|20[0-9]{2})\b/);return match?match[0]:''};
  const buckets=new Map();
  const add=(key,index)=>{if(!key)return;const list=buckets.get(key)||[];list.push(index);buckets.set(key,list)};
  people.forEach((person,index)=>{
    const surnames=[normalize(person.last_name),normalize(person.marital_name)].filter(Boolean);
    const given=normalize(person.first_name);
    const birthYear=year(person.birth_date);
    surnames.forEach(name=>{add('s:'+name,index);if(given)add('sg:'+name+':'+given,index)});
    if(given&&birthYear)add('gy:'+given+':'+birthYear,index);
  });
  const pairs=new Set();
  for(const indices of buckets.values()){
    if(indices.length>250)continue;
    for(let i=0;i<indices.length;i++)for(let j=i+1;j<indices.length;j++)pairs.add(indices[i]+'|'+indices[j]);
  }
  const parentsByChild=new Map();
  for(const relation of db.prepare("SELECT person_id,related_person_id FROM relationships WHERE tree_id=? AND relationship_type='parent'").all(treeId)){
    const list=parentsByChild.get(relation.related_person_id)||[];
    list.push(relation.person_id);parentsByChild.set(relation.related_person_id,list);
  }
  const candidates=[];
  for(const key of pairs){
    const [leftIndex,rightIndex]=key.split('|').map(Number),a=people[leftIndex],b=people[rightIndex];
    const aGiven=normalize([a.first_name,a.second_name,a.third_name].join(' ')),bGiven=normalize([b.first_name,b.second_name,b.third_name].join(' '));
    const aFirst=normalize(a.first_name),bFirst=normalize(b.first_name);
    const aSurnames=[normalize(a.last_name),normalize(a.marital_name)].filter(Boolean),bSurnames=[normalize(b.last_name),normalize(b.marital_name)].filter(Boolean);
    const surnameMatch=aSurnames.some(name=>bSurnames.includes(name));
    const givenMatch=aGiven===bGiven||(aFirst&&aFirst===bFirst);
    const birthA=String(a.birth_date||''),birthB=String(b.birth_date||'');
    const exactBirth=!!birthA&&birthA===birthB;
    const yearA=year(birthA),yearB=year(birthB),sameBirthYear=!!yearA&&yearA===yearB;
    const placeA=normalize(a.birth_place),placeB=normalize(b.birth_place);
    const placeMatch=!!placeA&&placeA===placeB;
    const deathA=String(a.death_date||''),deathB=String(b.death_date||'');
    const exactDeath=!!deathA&&deathA===deathB;
    const parentsA=parentsByChild.get(a.id)||[],parentsB=parentsByChild.get(b.id)||[];
    const sharedParent=parentsA.some(id=>parentsB.includes(id));
    let score=0;const reasons=[];
    if(surnameMatch){score+=25;reasons.push('Nom de famille identique ou nom marital concordant')}
    if(givenMatch){score+=25;reasons.push('Prénoms identiques ou premier prénom concordant')}
    if(exactBirth){score+=30;reasons.push('Date de naissance identique')}
    else if(sameBirthYear){score+=15;reasons.push('Même année de naissance')}
    if(placeMatch){score+=10;reasons.push('Même lieu de naissance')}
    if(exactDeath){score+=5;reasons.push('Même date de décès')}
    if(sharedParent){score+=15;reasons.push('Au moins un parent commun enregistré')}
    if(a.gender!=='unknown'&&b.gender!=='unknown'&&a.gender!==b.gender){score-=20;reasons.push('Genre renseigné différent')}
    if(!givenMatch&&!exactBirth&&!sameBirthYear)score-=20;
    if(score>=45)candidates.push({score:Math.min(100,score),person_a:a,person_b:b,reasons});
  }
  candidates.sort((a,b)=>b.score-a.score||a.person_a.id-b.person_a.id);
  res.json({scanned:people.length,total:candidates.length,candidates:candidates.slice(0,200),truncated:candidates.length>200});
});

app.post('/api/v1/trees/:treeId/people/merge',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  const keepId=Number(req.body?.keep_person_id),mergeId=Number(req.body?.merge_person_id);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  if(!Number.isSafeInteger(keepId)||!Number.isSafeInteger(mergeId)||keepId===mergeId)return res.status(400).json({error:'Sélection de personnes invalide'});
  const keep=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(keepId,treeId);
  const duplicate=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(mergeId,treeId);
  if(!keep||!duplicate)return res.status(404).json({error:'Une des deux personnes est introuvable dans cet arbre'});
  const fields=['first_name','second_name','third_name','last_name','marital_name','gender','birth_date','birth_place','birth_historical_place_id','death_date','death_place','death_historical_place_id','biography','photo_url'];
  const choices=req.body?.field_sources&&typeof req.body.field_sources==='object'?req.body.field_sources:{};
  const merged={};
  for(const field of fields)merged[field]=choices[field]==='duplicate'?duplicate[field]:keep[field];
  const stats={relationships:0,events:0,sources:0,media:0,archives:0,citations:0,family_participations:0};
  try{
    db.exec('BEGIN IMMEDIATE');
    const changed=fields.filter(field=>String(keep[field]??'')!==String(merged[field]??''));
    if(changed.length)db.prepare('UPDATE people SET '+changed.map(field=>field+'=?').join(',')+',updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?').run(...changed.map(field=>merged[field]),keepId,treeId);

    const portraitExists=db.prepare("SELECT id FROM archive_documents WHERE tree_id=? AND person_id=? AND is_portrait=1 LIMIT 1").get(treeId,keepId);
    if(portraitExists)db.prepare("UPDATE archive_documents SET is_portrait=0 WHERE tree_id=? AND person_id=?").run(treeId,mergeId);

    const eventRows=db.prepare('SELECT id FROM person_events WHERE tree_id=? AND person_id=?').all(treeId,mergeId);
    stats.events=eventRows.length;
    db.prepare('UPDATE person_events SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId);
    stats.sources=db.prepare('UPDATE sources SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId).changes;
    stats.media=db.prepare('UPDATE media SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId).changes;
    stats.archives=db.prepare('UPDATE archive_documents SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId).changes;
    stats.citations=db.prepare('UPDATE source_citations SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId).changes;

    const participants=db.prepare('SELECT event_id,role FROM family_event_people WHERE person_id=?').all(mergeId);
    for(const participant of participants){
      const already=db.prepare('SELECT 1 FROM family_event_people WHERE event_id=? AND person_id=?').get(participant.event_id,keepId);
      if(already)db.prepare('DELETE FROM family_event_people WHERE event_id=? AND person_id=?').run(participant.event_id,mergeId);
      else db.prepare('UPDATE family_event_people SET person_id=? WHERE event_id=? AND person_id=?').run(keepId,participant.event_id,mergeId);
      stats.family_participations++;
    }

    const related=db.prepare('SELECT * FROM relationships WHERE tree_id=? AND (person_id=? OR related_person_id=?)').all(treeId,mergeId,mergeId);
    db.prepare('DELETE FROM relationships WHERE tree_id=? AND (person_id=? OR related_person_id=?)').run(treeId,mergeId,mergeId);
    const addRelationship=db.prepare('INSERT OR IGNORE INTO relationships(tree_id,person_id,related_person_id,relationship_type,start_date,end_date,notes) VALUES(?,?,?,?,?,?,?)');
    for(const relation of related){
      let from=relation.person_id===mergeId?keepId:relation.person_id;
      let to=relation.related_person_id===mergeId?keepId:relation.related_person_id;
      if(from===to)continue;
      if(relation.relationship_type==='spouse'){
        if(from>to)[from,to]=[to,from];
        const spouseExists=db.prepare("SELECT id FROM relationships WHERE tree_id=? AND relationship_type='spouse' AND ((person_id=? AND related_person_id=?) OR (person_id=? AND related_person_id=?))").get(treeId,from,to,to,from);
        if(spouseExists)continue;
      }
      stats.relationships+=addRelationship.run(treeId,from,to,relation.relationship_type,relation.start_date,relation.end_date,relation.notes).changes;
    }

    db.prepare('UPDATE person_change_history SET person_id=? WHERE tree_id=? AND person_id=?').run(keepId,treeId,mergeId);
    const layout=db.prepare('SELECT layout_json FROM tree_layouts WHERE tree_id=?').get(treeId);
    if(layout){
      try{
        const positions=JSON.parse(layout.layout_json||'{}');
        const oldPosition=positions[String(mergeId)]??positions[mergeId];
        if(oldPosition!==undefined&&!positions[String(keepId)])positions[String(keepId)]=oldPosition;
        delete positions[String(mergeId)];delete positions[mergeId];
        db.prepare('UPDATE tree_layouts SET layout_json=?,updated_at=CURRENT_TIMESTAMP WHERE tree_id=?').run(JSON.stringify(positions),treeId);
      }catch{}
    }

    const after=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(keepId,treeId);
    db.prepare('INSERT INTO person_change_history(tree_id,person_id,changed_by,changed_fields,before_data,after_data) VALUES(?,?,?,?,?,?)')
      .run(treeId,keepId,req.user.id,JSON.stringify(['fusion de fiche']),JSON.stringify({merged_person_id:mergeId,merged_person:duplicate}),JSON.stringify(after));
    db.prepare('DELETE FROM people WHERE id=? AND tree_id=?').run(mergeId,treeId);
    db.exec('COMMIT');
    res.json({message:'Fusion terminée',kept_person_id:keepId,removed_person_id:mergeId,stats,person:after});
  }catch(error){try{db.exec('ROLLBACK')}catch{};throw error}
});

app.put('/api/v1/trees/:treeId/people/:personId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id)) return res.status(404).json({error:'Arbre introuvable'});
  const p=req.body||{};
  const existing=db.prepare('SELECT * FROM people WHERE id=? AND tree_id=?').get(req.params.personId,req.params.treeId);
  if(!existing) return res.status(404).json({error:'Personne introuvable'});
  if(!historicalPlaceBelongsToTree(p.birth_historical_place_id===undefined?existing.birth_historical_place_id:p.birth_historical_place_id,req.params.treeId)||!historicalPlaceBelongsToTree(p.death_historical_place_id===undefined?existing.death_historical_place_id:p.death_historical_place_id,req.params.treeId))return res.status(400).json({error:'Le lieu historique doit appartenir à cet arbre'});
  const fields=['first_name','second_name','third_name','last_name','marital_name','birth_date','birth_place','death_date','death_place','gender','biography','photo_url','birth_historical_place_id','death_historical_place_id'];
  const values=fields.map(k=>p[k]===undefined?existing[k]:p[k]);
  const changedFields=fields.filter((field,index)=>String(existing[field]??'')!==String(values[index]??''));
  const beforeData=Object.fromEntries(fields.map(field=>[field,existing[field]]));
  db.prepare(`UPDATE people SET ${fields.map(k=>k+'=?').join(',')},updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?`).run(...values,req.params.personId,req.params.treeId);
  const updated=db.prepare('SELECT * FROM people WHERE id=?').get(req.params.personId);
  if(changedFields.length){
    const afterData=Object.fromEntries(fields.map(field=>[field,updated[field]]));
    db.prepare('INSERT INTO person_change_history(tree_id,person_id,changed_by,changed_fields,before_data,after_data) VALUES(?,?,?,?,?,?)')
      .run(req.params.treeId,req.params.personId,req.user.id,JSON.stringify(changedFields),JSON.stringify(beforeData),JSON.stringify(afterData));
  }
  res.json(updated);
});
app.get('/api/v1/trees/:treeId/people/:personId/history',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  if(!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(req.params.personId,req.params.treeId))return res.status(404).json({error:'Personne introuvable'});
  const rows=db.prepare('SELECT id,changed_by,changed_fields,before_data,after_data,created_at FROM person_change_history WHERE tree_id=? AND person_id=? ORDER BY id DESC LIMIT 50').all(req.params.treeId,req.params.personId);
  res.json(rows.map(row=>({...row,changed_fields:JSON.parse(row.changed_fields),before_data:JSON.parse(row.before_data),after_data:JSON.parse(row.after_data)})));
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
app.get('/api/v1/trees/:treeId/people/:personId/events',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  if(!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(req.params.personId,req.params.treeId))return res.status(404).json({error:'Personne introuvable'});
  res.json(db.prepare('SELECT pe.*,hp.place_name AS historical_place_name FROM person_events pe LEFT JOIN historical_places hp ON hp.id=pe.historical_place_id WHERE pe.tree_id=? AND pe.person_id=? ORDER BY pe.event_date IS NULL,pe.event_date,pe.id').all(req.params.treeId,req.params.personId));
});
app.post('/api/v1/trees/:treeId/people/:personId/events',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  if(!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(req.params.personId,req.params.treeId))return res.status(404).json({error:'Personne introuvable'});
  const e=req.body||{};
  if(!e.event_type?.trim())return res.status(400).json({error:'Le type d’événement est obligatoire'});
  if(!historicalPlaceBelongsToTree(e.historical_place_id,req.params.treeId))return res.status(400).json({error:'Le lieu historique doit appartenir à cet arbre'});
  const result=db.prepare('INSERT INTO person_events(tree_id,person_id,event_type,event_date,event_place,description,historical_place_id) VALUES(?,?,?,?,?,?,?)')
    .run(req.params.treeId,req.params.personId,e.event_type.trim(),e.event_date||null,e.event_place||null,e.description||'',e.historical_place_id||null);
  res.status(201).json(db.prepare('SELECT * FROM person_events WHERE id=?').get(result.lastInsertRowid));
});
app.delete('/api/v1/trees/:treeId/people/:personId/events/:eventId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const result=db.prepare('DELETE FROM person_events WHERE id=? AND tree_id=? AND person_id=?').run(req.params.eventId,req.params.treeId,req.params.personId);
  if(!result.changes)return res.status(404).json({error:'Événement introuvable'});
  res.status(204).end();
});

app.get('/api/v1/trees/:treeId/family-events',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const events=db.prepare(`SELECT e.*,s.title AS source_title,s.url AS source_url,s.reference AS source_reference,hp.place_name AS historical_place_name
    FROM family_events e LEFT JOIN sources s ON s.id=e.source_id LEFT JOIN historical_places hp ON hp.id=e.historical_place_id
    WHERE e.tree_id=? ORDER BY e.event_date IS NULL,e.event_date,e.id`).all(req.params.treeId);
  const participants=db.prepare(`SELECT fp.event_id,fp.person_id,fp.role,p.first_name,p.second_name,p.third_name,p.last_name,p.marital_name
    FROM family_event_people fp JOIN people p ON p.id=fp.person_id
    WHERE fp.event_id IN (SELECT id FROM family_events WHERE tree_id=?) ORDER BY p.last_name,p.first_name`).all(req.params.treeId);
  res.json(events.map(event=>({...event,participants:participants.filter(p=>p.event_id===event.id)})));
});
app.post('/api/v1/trees/:treeId/family-events',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const e=req.body||{},participants=Array.isArray(e.participants)?e.participants:[];
  if(!e.event_type?.trim())return res.status(400).json({error:'Le type d’événement est obligatoire'});
  if(!participants.length)return res.status(400).json({error:'Associez au moins une personne à cet événement'});
  if(e.source_id&&!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(e.source_id,req.params.treeId))return res.status(400).json({error:'Source inconnue dans cet arbre'});
  if(!historicalPlaceBelongsToTree(e.historical_place_id,req.params.treeId))return res.status(400).json({error:'Le lieu historique doit appartenir à cet arbre'});
  const unique=[...new Map(participants.map(p=>[Number(p.person_id),{person_id:Number(p.person_id),role:String(p.role||'participant').trim().slice(0,80)}])).values()];
  const ids=unique.map(p=>p.person_id);
  const valid=db.prepare('SELECT COUNT(*) AS n FROM people WHERE tree_id=? AND id IN ('+ids.map(()=>'?').join(',')+')').get(req.params.treeId,...ids).n;
  if(valid!==ids.length)return res.status(400).json({error:'Toutes les personnes doivent appartenir à cet arbre'});
  db.exec('BEGIN');
  try{
    const result=db.prepare('INSERT INTO family_events(tree_id,event_type,event_date,event_place,description,source_id,historical_place_id) VALUES(?,?,?,?,?,?,?)')
      .run(req.params.treeId,e.event_type.trim(),e.event_date||null,e.event_place||null,e.description||'',e.source_id||null,e.historical_place_id||null);
    const add=db.prepare('INSERT INTO family_event_people(event_id,person_id,role) VALUES(?,?,?)');
    unique.forEach(p=>add.run(result.lastInsertRowid,p.person_id,p.role));
    db.exec('COMMIT');
    const event=db.prepare('SELECT e.*,hp.place_name AS historical_place_name FROM family_events e LEFT JOIN historical_places hp ON hp.id=e.historical_place_id WHERE e.id=?').get(result.lastInsertRowid);
    const people=db.prepare('SELECT fp.person_id,fp.role,p.first_name,p.second_name,p.third_name,p.last_name,p.marital_name FROM family_event_people fp JOIN people p ON p.id=fp.person_id WHERE fp.event_id=?').all(result.lastInsertRowid);
    res.status(201).json({...event,participants:people});
  }catch(error){db.exec('ROLLBACK');throw error;}
});
app.delete('/api/v1/trees/:treeId/family-events/:eventId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const result=db.prepare('DELETE FROM family_events WHERE id=? AND tree_id=?').run(req.params.eventId,req.params.treeId);
  if(!result.changes)return res.status(404).json({error:'Événement familial introuvable'});
  res.status(204).end();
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
  const r=db.prepare('INSERT INTO sources(tree_id,person_id,title,source_type,repository,url,reference,notes,author,publication_title,publication_date,accessed_date,confidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(req.params.treeId,s.person_id||null,s.title.trim(),s.source_type||'other',s.repository||null,s.url||null,s.reference||null,s.notes||'',s.author||null,s.publication_title||null,s.publication_date||null,s.accessed_date||null,['à vérifier','probable','confirmée','contestée'].includes(s.confidence)?s.confidence:'à vérifier');
  res.status(201).json(db.prepare('SELECT * FROM sources WHERE id=?').get(r.lastInsertRowid));
});

app.put('/api/v1/trees/:treeId/sources/:sourceId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const existing=db.prepare('SELECT * FROM sources WHERE id=? AND tree_id=?').get(req.params.sourceId,req.params.treeId);
  if(!existing)return res.status(404).json({error:'Source introuvable'});
  const s=req.body||{};
  if(!s.title?.trim())return res.status(400).json({error:'Titre de la source obligatoire'});
  if(s.person_id&&!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(s.person_id,req.params.treeId))return res.status(400).json({error:'Personne inconnue dans cet arbre'});
  const confidence=['à vérifier','probable','confirmée','contestée'].includes(s.confidence)?s.confidence:'à vérifier';
  db.prepare(`UPDATE sources SET person_id=?,title=?,source_type=?,repository=?,url=?,reference=?,notes=?,author=?,publication_title=?,publication_date=?,accessed_date=?,confidence=? WHERE id=? AND tree_id=?`)
    .run(s.person_id||null,s.title.trim(),s.source_type||'other',s.repository||null,s.url||null,s.reference||null,s.notes||'',s.author||null,s.publication_title||null,s.publication_date||null,s.accessed_date||null,confidence,req.params.sourceId,req.params.treeId);
  res.json(db.prepare('SELECT * FROM sources WHERE id=? AND tree_id=?').get(req.params.sourceId,req.params.treeId));
});
app.delete('/api/v1/trees/:treeId/sources/:sourceId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const result=db.prepare('DELETE FROM sources WHERE id=? AND tree_id=?').run(req.params.sourceId,req.params.treeId);
  if(!result.changes)return res.status(404).json({error:'Source introuvable'});
  res.status(204).end();
});


app.get('/api/v1/trees/:treeId/citations',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  res.json(db.prepare(`SELECT c.*,p.first_name,p.last_name,s.title AS source_title,s.source_type,s.repository,s.reference,s.url,
      pe.event_type AS person_event_type,pe.event_date AS person_event_date,
      fe.event_type AS family_event_type,fe.event_date AS family_event_date
    FROM source_citations c
    JOIN people p ON p.id=c.person_id
    JOIN sources s ON s.id=c.source_id
    LEFT JOIN person_events pe ON pe.id=c.person_event_id
    LEFT JOIN family_events fe ON fe.id=c.family_event_id
    WHERE c.tree_id=? ORDER BY c.created_at DESC,c.id DESC`).all(req.params.treeId));
});
app.post('/api/v1/trees/:treeId/citations',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const c=req.body||{},treeId=req.params.treeId;
  if(!c.person_id||!c.source_id||!c.claim_label?.trim())return res.status(400).json({error:'Personne, source et information justifiée obligatoires'});
  if(!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(c.person_id,treeId))return res.status(400).json({error:'Personne inconnue dans cet arbre'});
  if(!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(c.source_id,treeId))return res.status(400).json({error:'Source inconnue dans cet arbre'});
  if(c.person_event_id&&!db.prepare('SELECT id FROM person_events WHERE id=? AND person_id=? AND tree_id=?').get(c.person_event_id,c.person_id,treeId))return res.status(400).json({error:'Événement personnel non associé à cette personne'});
  if(c.family_event_id&&!db.prepare('SELECT id FROM family_events WHERE id=? AND tree_id=?').get(c.family_event_id,treeId))return res.status(400).json({error:'Événement familial inconnu dans cet arbre'});
  const evidence=['primaire','secondaire','indirecte'].includes(c.evidence_type)?c.evidence_type:'primaire';
  const status=['à vérifier','corroborée','contradictoire','rejetée'].includes(c.verification_status)?c.verification_status:'à vérifier';
  const result=db.prepare(`INSERT INTO source_citations(tree_id,person_id,person_event_id,family_event_id,source_id,claim_label,claim_value,evidence_type,verification_status,notes)
    VALUES(?,?,?,?,?,?,?,?,?,?)`).run(treeId,c.person_id,c.person_event_id||null,c.family_event_id||null,c.source_id,c.claim_label.trim(),c.claim_value||'',evidence,status,c.notes||'');
  res.status(201).json(db.prepare('SELECT * FROM source_citations WHERE id=?').get(result.lastInsertRowid));
});
app.put('/api/v1/trees/:treeId/citations/:citationId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const existing=db.prepare('SELECT * FROM source_citations WHERE id=? AND tree_id=?').get(req.params.citationId,req.params.treeId);
  if(!existing)return res.status(404).json({error:'Citation introuvable'});
  const c=req.body||{};
  const status=['à vérifier','corroborée','contradictoire','rejetée'].includes(c.verification_status)?c.verification_status:existing.verification_status;
  const notes=c.notes===undefined?existing.notes:String(c.notes);
  db.prepare('UPDATE source_citations SET verification_status=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?')
    .run(status,notes,req.params.citationId,req.params.treeId);
  res.json(db.prepare('SELECT * FROM source_citations WHERE id=? AND tree_id=?').get(req.params.citationId,req.params.treeId));
});
app.delete('/api/v1/trees/:treeId/citations/:citationId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const result=db.prepare('DELETE FROM source_citations WHERE id=? AND tree_id=?').run(req.params.citationId,req.params.treeId);
  if(!result.changes)return res.status(404).json({error:'Citation introuvable'});
  res.status(204).end();
});


const fullNameForAnomaly = person => [person?.first_name,person?.last_name].filter(Boolean).join(' ')||'Cette personne';
const anomalyDate = value => {
  const match=String(value||'').trim().match(/^(\\d{4})(?:-(\\d{2})(?:-(\\d{2}))?)?/);
  if(!match)return null;
  const year=Number(match[1]),month=Number(match[2]||1),day=Number(match[3]||1);
  const check=new Date(Date.UTC(year,month-1,day));
  if(month<1||month>12||day<1||day>31||check.getUTCFullYear()!==year||check.getUTCMonth()!==month-1||check.getUTCDate()!==day)return null;
  return {year,month,day,ordinal:year*10000+month*100+day,precision:match[3]?'day':match[2]?'month':'year'};
};
const comparePartialDates = (left,right) => {
  if(!left||!right)return null;
  if(left.year!==right.year)return left.year<right.year?-1:1;
  if(left.precision==='year'||right.precision==='year')return 0;
  if(left.month!==right.month)return left.month<right.month?-1:1;
  if(left.precision!=='day'||right.precision!=='day')return 0;
  return left.day===right.day?0:left.day<right.day?-1:1;
};
app.get('/api/v1/trees/:treeId/layout',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const row=db.prepare('SELECT layout_json,updated_at FROM tree_layouts WHERE tree_id=?').get(treeId);
  let layout={};
  if(row){try{layout=JSON.parse(row.layout_json)||{};}catch{layout={};}}
  res.json({layout,updated_at:row?.updated_at||null});
});
app.put('/api/v1/trees/:treeId/layout',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const layout=req.body?.layout;
  if(!layout||typeof layout!=='object'||Array.isArray(layout)||Object.keys(layout).length>5000)
    return res.status(400).json({error:'Disposition invalide'});
  const personIds=new Set(db.prepare('SELECT id FROM people WHERE tree_id=?').all(treeId).map(row=>String(row.id)));
  const clean={};
  for(const [id,position] of Object.entries(layout)){
    if(!personIds.has(id))return res.status(400).json({error:'Une personne de la disposition ne fait pas partie de cet arbre'});
    const generation=Number(position?.generation),order=Number(position?.order);
    if(!Number.isInteger(generation)||generation<0||generation>100||!Number.isInteger(order)||order<0||order>5000)
      return res.status(400).json({error:'Coordonnées de disposition invalides'});
    clean[id]={generation,order};
  }
  db.prepare(`INSERT INTO tree_layouts(tree_id,layout_json) VALUES(?,?)
    ON CONFLICT(tree_id) DO UPDATE SET layout_json=excluded.layout_json,updated_at=CURRENT_TIMESTAMP`)
    .run(treeId,JSON.stringify(clean));
  res.json({layout:clean,updated_at:db.prepare('SELECT updated_at FROM tree_layouts WHERE tree_id=?').get(treeId).updated_at});
});
app.get('/api/v1/trees/:treeId/places',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  res.json(db.prepare('SELECT id,place_name,latitude,longitude,display_name,geocoding_source,updated_at FROM place_coordinates WHERE tree_id=? ORDER BY place_name COLLATE NOCASE').all(treeId));
});
app.put('/api/v1/trees/:treeId/places',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const placeName=String(req.body?.place_name||'').trim().slice(0,250);
  const latitude=Number(req.body?.latitude),longitude=Number(req.body?.longitude);
  const displayName=String(req.body?.display_name||'').trim().slice(0,500);
  const source=req.body?.geocoding_source==='openstreetmap'?'openstreetmap':'manual';
  if(!placeName)return res.status(400).json({error:'Le nom du lieu est obligatoire'});
  if(!Number.isFinite(latitude)||latitude < -90||latitude > 90||!Number.isFinite(longitude)||longitude < -180||longitude > 180)
    return res.status(400).json({error:'Coordonnées invalides : latitude entre -90 et 90, longitude entre -180 et 180'});
  db.prepare(`INSERT INTO place_coordinates(tree_id,place_name,latitude,longitude,display_name,geocoding_source)
    VALUES(?,?,?,?,?,?)
    ON CONFLICT(tree_id,place_name COLLATE NOCASE) DO UPDATE SET latitude=excluded.latitude,longitude=excluded.longitude,
    display_name=excluded.display_name,geocoding_source=excluded.geocoding_source,updated_at=CURRENT_TIMESTAMP`)
    .run(treeId,placeName,latitude,longitude,displayName,source);
  res.json(db.prepare('SELECT id,place_name,latitude,longitude,display_name,geocoding_source,updated_at FROM place_coordinates WHERE tree_id=? AND place_name=?').get(treeId,placeName));
});
app.get('/api/v1/trees/:treeId/historical-places',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const sql='SELECT hp.*,parent.place_name AS parent_name,s.title AS source_title FROM historical_places hp LEFT JOIN historical_places parent ON parent.id=hp.parent_place_id LEFT JOIN sources s ON s.id=hp.source_id WHERE hp.tree_id=? ORDER BY hp.place_name COLLATE NOCASE';
  res.json(db.prepare(sql).all(treeId));
});
app.post('/api/v1/trees/:treeId/historical-places',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const body=req.body||{},name=String(body.place_name||'').trim().slice(0,250);
  const type=['country','region','department','commune','parish','locality','other'].includes(body.place_type)?body.place_type:'commune';
  const country=String(body.country||'').trim().slice(0,120),alternateNames=String(body.alternate_names||'').trim().slice(0,2000);
  const validFrom=String(body.valid_from||'').trim().slice(0,40)||null,validTo=String(body.valid_to||'').trim().slice(0,40)||null;
  const notes=String(body.notes||'').trim().slice(0,5000),parentId=body.parent_place_id?Number(body.parent_place_id):null,sourceId=body.source_id?Number(body.source_id):null;
  const latitude=body.latitude===''||body.latitude===undefined||body.latitude===null?null:Number(body.latitude),longitude=body.longitude===''||body.longitude===undefined||body.longitude===null?null:Number(body.longitude);
  if((latitude===null)!==(longitude===null)||(latitude!==null&&(!Number.isFinite(latitude)||latitude < -90||latitude > 90||!Number.isFinite(longitude)||longitude < -180||longitude > 180)))return res.status(400).json({error:'Les coordonnées doivent être valides et fournies ensemble'});
  if(!name)return res.status(400).json({error:'Le nom du lieu est obligatoire'});
  if(parentId!==null&&(!Number.isSafeInteger(parentId)||!db.prepare('SELECT id FROM historical_places WHERE id=? AND tree_id=?').get(parentId,treeId)))return res.status(400).json({error:'Le lieu parent est invalide'});
  if(sourceId!==null&&(!Number.isSafeInteger(sourceId)||!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(sourceId,treeId)))return res.status(400).json({error:'La source documentaire est invalide'});
  const result=db.prepare('INSERT INTO historical_places(tree_id,place_name,place_type,country,parent_place_id,alternate_names,valid_from,valid_to,notes,source_id,latitude,longitude) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(treeId,name,type,country,parentId,alternateNames,validFrom,validTo,notes,sourceId,latitude,longitude);
  res.status(201).json(db.prepare('SELECT * FROM historical_places WHERE id=?').get(Number(result.lastInsertRowid)));
});
app.put('/api/v1/trees/:treeId/historical-places/:placeId',auth,(req,res)=>{
  const treeId=Number(req.params.treeId),placeId=Number(req.params.placeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const current=db.prepare('SELECT * FROM historical_places WHERE id=? AND tree_id=?').get(placeId,treeId);
  if(!current)return res.status(404).json({error:'Lieu introuvable'});
  const body=req.body||{},name=String(body.place_name||'').trim().slice(0,250);
  const type=['country','region','department','commune','parish','locality','other'].includes(body.place_type)?body.place_type:'commune';
  const parentId=body.parent_place_id?Number(body.parent_place_id):null,sourceId=body.source_id?Number(body.source_id):null;
  const latitude=body.latitude===''||body.latitude===undefined||body.latitude===null?null:Number(body.latitude),longitude=body.longitude===''||body.longitude===undefined||body.longitude===null?null:Number(body.longitude);
  if((latitude===null)!==(longitude===null)||(latitude!==null&&(!Number.isFinite(latitude)||latitude < -90||latitude > 90||!Number.isFinite(longitude)||longitude < -180||longitude > 180)))return res.status(400).json({error:'Les coordonnées doivent être valides et fournies ensemble'});
  if(!name)return res.status(400).json({error:'Le nom du lieu est obligatoire'});
  if(parentId===placeId)return res.status(400).json({error:'Un lieu ne peut pas être son propre parent'});
  if(parentId!==null&&(!Number.isSafeInteger(parentId)||!db.prepare('SELECT id FROM historical_places WHERE id=? AND tree_id=?').get(parentId,treeId)))return res.status(400).json({error:'Le lieu parent est invalide'});
  if(sourceId!==null&&(!Number.isSafeInteger(sourceId)||!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(sourceId,treeId)))return res.status(400).json({error:'La source documentaire est invalide'});
  let ancestor=parentId,visited=new Set([placeId]);
  while(ancestor){if(visited.has(ancestor))return res.status(400).json({error:'Cette hiérarchie créerait une boucle'});visited.add(ancestor);ancestor=db.prepare('SELECT parent_place_id FROM historical_places WHERE id=? AND tree_id=?').get(ancestor,treeId)?.parent_place_id||null}
  const sql='UPDATE historical_places SET place_name=?,place_type=?,country=?,parent_place_id=?,alternate_names=?,valid_from=?,valid_to=?,notes=?,source_id=?,latitude=?,longitude=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=?';
  db.prepare(sql).run(name,type,String(body.country||'').trim().slice(0,120),parentId,String(body.alternate_names||'').trim().slice(0,2000),String(body.valid_from||'').trim().slice(0,40)||null,String(body.valid_to||'').trim().slice(0,40)||null,String(body.notes||'').trim().slice(0,5000),sourceId,latitude,longitude,placeId,treeId);
  res.json(db.prepare('SELECT * FROM historical_places WHERE id=?').get(placeId));
});
app.delete('/api/v1/trees/:treeId/historical-places/:placeId',auth,(req,res)=>{
  const treeId=Number(req.params.treeId),placeId=Number(req.params.placeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  db.prepare('UPDATE people SET birth_historical_place_id=NULL WHERE tree_id=? AND birth_historical_place_id=?').run(treeId,placeId);
  db.prepare('UPDATE people SET death_historical_place_id=NULL WHERE tree_id=? AND death_historical_place_id=?').run(treeId,placeId);
  db.prepare('UPDATE person_events SET historical_place_id=NULL WHERE tree_id=? AND historical_place_id=?').run(treeId,placeId);
  db.prepare('UPDATE family_events SET historical_place_id=NULL WHERE tree_id=? AND historical_place_id=?').run(treeId,placeId);
  const result=db.prepare('DELETE FROM historical_places WHERE id=? AND tree_id=?').run(placeId,treeId);
  if(!result.changes)return res.status(404).json({error:'Lieu introuvable'});
  res.json({message:'Lieu supprimé'});
});
app.post('/api/v1/trees/:treeId/historical-places/import-csv',auth,(req,res)=>{
 const treeId=Number(req.params.treeId);
 if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
 const rows=req.body?.places;
 if(!Array.isArray(rows)||rows.length<1||rows.length>10000)return res.status(400).json({error:'Le fichier doit contenir entre 1 et 10 000 lieux'});
 const normalize=value=>String(value??'').normalize('NFD').replace(/[\\u0300-\\u036f]/g,'').toLocaleLowerCase('fr').replace(/[^a-z0-9]/g,'');
 const allowedTypes=new Set(['country','region','department','commune','parish','locality','other']);
 const existing=db.prepare('SELECT id,place_name FROM historical_places WHERE tree_id=?').all(treeId);
 const byName=new Map(existing.map(place=>[normalize(place.place_name),place.id]));
 const pending=[],invalidIndexes=[];
 rows.forEach((row,index)=>{
  const name=String(row?.place_name||'').trim().slice(0,250);
  if(!name){invalidIndexes.push(index+1);return}
  const key=normalize(name);
  if(byName.has(key)){const duplicateId=byName.get(key);pending.push({index,row,name,duplicateId,duplicateInFile:duplicateId===null});return}
  const type=allowedTypes.has(row.place_type)?row.place_type:'commune';
  const latitude=row.latitude===''||row.latitude===undefined||row.latitude===null?null:Number(row.latitude);
  const longitude=row.longitude===''||row.longitude===undefined||row.longitude===null?null:Number(row.longitude);
  if((latitude===null)!==(longitude===null)||(latitude!==null&&(!Number.isFinite(latitude)||latitude < -90||latitude > 90||!Number.isFinite(longitude)||longitude < -180||longitude > 180))){invalidIndexes.push(index+1);return}
  pending.push({index,row,name,key,type,latitude,longitude});
  byName.set(key,null);
 });
 let created=0,duplicates=0,invalid=invalidIndexes.length,linkedParents=0;
 const insertedByName=new Map();
 db.exec('BEGIN');
 try{
  const insert=db.prepare('INSERT INTO historical_places(tree_id,place_name,place_type,country,alternate_names,valid_from,valid_to,notes,source_id,latitude,longitude) VALUES(?,?,?,?,?,?,?,?,?,?,?)');
  for(const item of pending){
   if(item.duplicateId){duplicates++;insertedByName.set(item.key,item.duplicateId);continue}
   if(item.duplicateInFile){duplicates++;continue}
   if(!item.key){invalid++;continue}
   const row=item.row||{};
   const sourceId=row.source_id?Number(row.source_id):null;
   if(sourceId!==null&&(!Number.isSafeInteger(sourceId)||!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(sourceId,treeId))){invalid++;continue}
   const result=insert.run(treeId,item.name,item.type,String(row.country||'France').trim().slice(0,120),String(row.alternate_names||'').trim().slice(0,2000),String(row.valid_from||'').trim().slice(0,40)||null,String(row.valid_to||'').trim().slice(0,40)||null,String(row.notes||'').trim().slice(0,5000),sourceId,item.latitude,item.longitude);
   insertedByName.set(item.key,Number(result.lastInsertRowid));created++;
  }
  const setParent=db.prepare('UPDATE historical_places SET parent_place_id=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND tree_id=? AND parent_place_id IS NULL');
  for(const item of pending){
   const row=item.row||{},childId=insertedByName.get(item.key),parentName=normalize(row.parent_name);
   const parentId=parentName?insertedByName.get(parentName)||byName.get(parentName):null;
   if(childId&&parentId&&childId!==parentId&&setParent.run(parentId,childId,treeId).changes)linkedParents++;
  }
  db.exec('COMMIT');
 }catch(error){db.exec('ROLLBACK');throw error}
 res.status(201).json({created,duplicates_skipped:duplicates,invalid_rows:invalid,parents_linked:linkedParents,rows_received:rows.length});
});
app.get('/api/v1/trees/:treeId/historical-place-changes',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const rows=db.prepare(`SELECT hpc.*,source_place.place_name AS from_place_name,target_place.place_name AS to_place_name,s.title AS source_title
    FROM historical_place_changes hpc
    JOIN historical_places source_place ON source_place.id=hpc.from_place_id
    JOIN historical_places target_place ON target_place.id=hpc.to_place_id
    LEFT JOIN sources s ON s.id=hpc.source_id
    WHERE hpc.tree_id=? ORDER BY hpc.effective_date,hpc.id`).all(treeId);
  res.json(rows);
});
app.post('/api/v1/trees/:treeId/historical-place-changes',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const body=req.body||{},fromId=Number(body.from_place_id),toId=Number(body.to_place_id);
  const type=['creation','abolition','merger','split','renamed','department_change','boundary_change'].includes(body.change_type)?body.change_type:'renamed';
  const date=String(body.effective_date||'').trim().slice(0,40),notes=String(body.notes||'').trim().slice(0,5000),sourceId=body.source_id?Number(body.source_id):null;
  if(!Number.isSafeInteger(fromId)||!Number.isSafeInteger(toId)||fromId===toId)return res.status(400).json({error:'Sélectionnez deux lieux différents'});
  if(!date||!/(?:^|\D)(?:1[0-9]{3}|20[0-9]{2})(?:$|\D)/.test(date))return res.status(400).json({error:'La date doit contenir une année valide'});
  const from=db.prepare('SELECT id FROM historical_places WHERE id=? AND tree_id=?').get(fromId,treeId),to=db.prepare('SELECT id FROM historical_places WHERE id=? AND tree_id=?').get(toId,treeId);
  if(!from||!to)return res.status(400).json({error:'Les deux lieux doivent appartenir à cet arbre'});
  if(sourceId&&!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(sourceId,treeId))return res.status(400).json({error:'La source documentaire est invalide'});
  const result=db.prepare('INSERT INTO historical_place_changes(tree_id,from_place_id,to_place_id,change_type,effective_date,notes,source_id) VALUES(?,?,?,?,?,?,?)').run(treeId,fromId,toId,type,date,notes,sourceId);
  res.status(201).json(db.prepare(`SELECT hpc.*,source_place.place_name AS from_place_name,target_place.place_name AS to_place_name,s.title AS source_title
    FROM historical_place_changes hpc JOIN historical_places source_place ON source_place.id=hpc.from_place_id JOIN historical_places target_place ON target_place.id=hpc.to_place_id LEFT JOIN sources s ON s.id=hpc.source_id WHERE hpc.id=?`).get(Number(result.lastInsertRowid)));
});
app.delete('/api/v1/trees/:treeId/historical-place-changes/:changeId',auth,(req,res)=>{
  const treeId=Number(req.params.treeId),changeId=Number(req.params.changeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const result=db.prepare('DELETE FROM historical_place_changes WHERE id=? AND tree_id=?').run(changeId,treeId);
  if(!result.changes)return res.status(404).json({error:'Transformation introuvable'});
  res.json({message:'Transformation supprimée'});
});
app.get('/api/v1/trees/:treeId/report-data',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const tree=db.prepare('SELECT id,name,created_at FROM trees WHERE id=?').get(treeId);
  const personEvents=db.prepare('SELECT e.*,p.first_name,p.last_name FROM person_events e JOIN people p ON p.id=e.person_id WHERE e.tree_id=? ORDER BY e.event_date,e.id').all(treeId);
  res.json({tree,person_events:personEvents});
});
app.get('/api/v1/trees/:treeId/anomalies',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const people=db.prepare('SELECT * FROM people WHERE tree_id=?').all(treeId);
  const byId=new Map(people.map(person=>[person.id,person]));
  const relationships=db.prepare('SELECT * FROM relationships WHERE tree_id=?').all(treeId);
  const personEvents=db.prepare('SELECT * FROM person_events WHERE tree_id=?').all(treeId);
  const familyEvents=db.prepare('SELECT e.*,GROUP_CONCAT(ep.person_id) AS participant_ids FROM family_events e LEFT JOIN family_event_people ep ON ep.event_id=e.id WHERE e.tree_id=? GROUP BY e.id').all(treeId);
  const citations=db.prepare('SELECT c.*,p.first_name,p.last_name,p.birth_date,p.death_date,s.title AS source_title FROM source_citations c JOIN people p ON p.id=c.person_id JOIN sources s ON s.id=c.source_id WHERE c.tree_id=?').all(treeId);
  const anomalies=[];
  const add=(type,severity,title,description,personIds=[],extra='')=>{
    const fingerprint=[type,...personIds.slice().sort((a,b)=>a-b),extra].join('|');
    anomalies.push({fingerprint,type,severity,title,description,person_ids:personIds});
  };
  for(const person of people){
    const birth=anomalyDate(person.birth_date),death=anomalyDate(person.death_date);
    if(birth&&death&&comparePartialDates(birth,death)===1)add('birth_after_death','error','Naissance après le décès',fullNameForAnomaly(person)+' a une date de naissance postérieure à sa date de décès.',[person.id],person.birth_date+'|'+person.death_date);
    if(birth&&death&&birth.precision==='day'&&death.precision==='day'&&birth.ordinal===death.ordinal)add('same_birth_death_day','warning','Naissance et décès le même jour',fullNameForAnomaly(person)+' possède la même date de naissance et de décès. Vérifiez qu’il ne s’agit pas d’une date approximative.',[person.id],person.birth_date);
  }
  for(const relation of relationships){
    const person=byId.get(relation.person_id),related=byId.get(relation.related_person_id);
    if(relation.relationship_type==='parent'&&person&&related){
      const parentBirth=anomalyDate(person.birth_date),childBirth=anomalyDate(related.birth_date);
      if(parentBirth&&childBirth&&comparePartialDates(parentBirth,childBirth)===1)add('parent_born_after_child','error','Filiation chronologiquement impossible',fullNameForAnomaly(person)+' est indiqué comme parent de '+fullNameForAnomaly(related)+', mais sa naissance est postérieure à celle de l’enfant.',[person.id,related.id],person.birth_date+'|'+related.birth_date);
      else if(parentBirth&&childBirth){
        const age=childBirth.year-parentBirth.year;
        if(age<12||age>80)add('unusual_parent_age','warning','Âge parental inhabituel',fullNameForAnomaly(person)+' aurait environ '+age+' ans à la naissance de '+fullNameForAnomaly(related)+'. Vérifiez les dates et la filiation.',[person.id,related.id],String(age));
      }
    }
    if(relation.relationship_type==='spouse'&&relation.start_date&&relation.end_date){
      const start=anomalyDate(relation.start_date),end=anomalyDate(relation.end_date);
      if(start&&end&&comparePartialDates(end,start)===-1)add('union_end_before_start','error','Fin d’union antérieure au début', 'Une union entre '+fullNameForAnomaly(person||{})+' et '+fullNameForAnomaly(related||{})+' se termine avant sa date de début.',[relation.person_id,relation.related_person_id],relation.start_date+'|'+relation.end_date);
    }
  }

  const parentGraph=new Map();
  relationships.filter(item=>item.relationship_type==='parent').forEach(item=>parentGraph.set(item.person_id,[...(parentGraph.get(item.person_id)||[]),item.related_person_id]));
  const visitState=new Map(),visitStack=[],reportedCycles=new Set();
  const visitPerson=id=>{
    visitState.set(id,1);visitStack.push(id);
    for(const childId of parentGraph.get(id)||[]){
      if(!byId.has(childId))continue;
      if(!visitState.has(childId))visitPerson(childId);
      else if(visitState.get(childId)===1){
        const cycleIds=visitStack.slice(visitStack.indexOf(childId)).sort((a,b)=>a-b);
        const key=cycleIds.join(',');
        if(!reportedCycles.has(key)){reportedCycles.add(key);add('parentage_cycle','error','Cycle dans les filiations','Une boucle de filiation a été détectée entre les personnes suivantes : '+cycleIds.map(id=>fullNameForAnomaly(byId.get(id))).join(', ')+'.',cycleIds,key);}
      }
    }
    visitStack.pop();visitState.set(id,2);
  };
  people.forEach(person=>{if(!visitState.has(person.id))visitPerson(person.id)});
  for(const event of personEvents){
    const person=byId.get(event.person_id);if(!person)continue;
    const date=anomalyDate(event.event_date),birth=anomalyDate(person.birth_date),death=anomalyDate(person.death_date);
    if(date&&birth&&comparePartialDates(date,birth)===-1)add('event_before_birth','error','Événement avant la naissance', 'L’événement « '+event.event_type+' » de '+fullNameForAnomaly(person)+' est daté avant sa naissance.',[person.id],event.id+'|'+event.event_date);
    if(date&&death&&comparePartialDates(date,death)===1)add('event_after_death','warning','Événement après le décès', 'L’événement « '+event.event_type+' » de '+fullNameForAnomaly(person)+' est daté après son décès.',[person.id],event.id+'|'+event.event_date);
  }
  for(const event of familyEvents){
    const date=anomalyDate(event.event_date);
    if(!date)continue;
    for(const id of String(event.participant_ids||'').split(',').filter(Boolean).map(Number)){
      const person=byId.get(id);if(!person)continue;
      const birth=anomalyDate(person.birth_date),death=anomalyDate(person.death_date);
      if(birth&&comparePartialDates(date,birth)===-1)add('family_event_before_birth','error','Événement familial avant une naissance', 'L’événement familial « '+event.event_type+' » est daté avant la naissance de '+fullNameForAnomaly(person)+'.',[person.id],event.id+'|'+event.event_date);
      if(death&&comparePartialDates(date,death)===1)add('family_event_after_death','warning','Événement familial après un décès', 'L’événement familial « '+event.event_type+' » est daté après le décès de '+fullNameForAnomaly(person)+'.',[person.id],event.id+'|'+event.event_date);
    }
  }
  for(const citation of citations){
    if(citation.verification_status==='contradictoire')add('contradictory_citation','warning','Preuve déclarée contradictoire','La source « '+citation.source_title+' » est marquée comme contradictoire pour '+citation.claim_label.toLowerCase()+'.',[citation.person_id],String(citation.id));
    const label=String(citation.claim_label||'').toLowerCase();
    const expected=label.includes('naissance')?anomalyDate(citation.birth_date):label.includes('décès')||label.includes('deces')?anomalyDate(citation.death_date):null;
    const stated=anomalyDate(citation.claim_value);
    const sameAtPrecision=expected&&stated&&(stated.precision==='year'?expected.year===stated.year:stated.precision==='month'?expected.year===stated.year&&expected.month===stated.month:expected.ordinal===stated.ordinal);
    if(expected&&stated&&!sameAtPrecision)add('citation_date_conflict','warning','Date différente dans une source','La date de '+citation.claim_label.toLowerCase()+' de '+citation.first_name+' '+citation.last_name+' ne correspond pas à la date enregistrée dans sa fiche.',[citation.person_id],citation.id+'|'+citation.claim_value);
  }
  const state=db.prepare('SELECT fingerprint,status,notes,updated_at FROM genealogy_anomaly_reviews WHERE tree_id=?').all(treeId);
  const reviews=new Map(state.map(item=>[item.fingerprint,item]));
  res.json(anomalies.map(item=>({...item,status:reviews.get(item.fingerprint)?.status||'open',notes:reviews.get(item.fingerprint)?.notes||'',updated_at:reviews.get(item.fingerprint)?.updated_at||null})));
});
app.put('/api/v1/trees/:treeId/anomalies/:fingerprint',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const fingerprint=req.params.fingerprint;
  const status=['open','resolved','dismissed'].includes(req.body?.status)?req.body.status:'open';
  const notes=String(req.body?.notes||'').slice(0,4000);
  db.prepare(`INSERT INTO genealogy_anomaly_reviews(tree_id,fingerprint,status,notes) VALUES(?,?,?,?)
    ON CONFLICT(tree_id,fingerprint) DO UPDATE SET status=excluded.status,notes=excluded.notes,updated_at=CURRENT_TIMESTAMP`)
    .run(treeId,fingerprint,status,notes);
  res.json(db.prepare('SELECT fingerprint,status,notes,updated_at FROM genealogy_anomaly_reviews WHERE tree_id=? AND fingerprint=?').get(treeId,fingerprint));
});



const gedcomDateToIso = value => {
  const match=String(value||'').trim().match(/^(?:ABT |BEF |AFT |EST )?(\d{1,2})? ?([A-Z]{3})? ?(\d{4})$/i);
  if(!match)return /^\d{4}$/.test(String(value||'').trim())?String(value).trim()+'-01-01':null;
  const months={JAN:'01',FEB:'02',MAR:'03',APR:'04',MAY:'05',JUN:'06',JUL:'07',AUG:'08',SEP:'09',OCT:'10',NOV:'11',DEC:'12'};
  return match[3]+'-'+(months[(match[2]||'JAN').toUpperCase()]||'01')+'-'+String(match[1]||'1').padStart(2,'0');
};
const isoToGedcomDate = value => {
  const m=String(value||'').match(/^(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?/);
  if(!m)return '';
  const months=['JAN','FEB','MAR','APR','MAY','JUN','JUL','AUG','SEP','OCT','NOV','DEC'];
  return m[3]&&m[2]?m[3]+' '+(months[Number(m[2])-1]||'JAN')+' '+m[1]:m[2]?(months[Number(m[2])-1]||'JAN')+' '+m[1]:m[1];
};
const parseGedcomRecords = text => {
  const lines=String(text||'').replace(/^\uFEFF/,'').split(/\r?\n/),stack=[],roots=[];
  for(const line of lines){
    const m=line.match(/^(\d+)\s+(?:(@[^@]+@)\s+)?([A-Z0-9_]+)(?:\s+(.*))?$/i);
    if(!m)continue;
    const item={level:Number(m[1]),pointer:m[2]||null,tag:m[3].toUpperCase(),value:m[4]||'',children:[]};
    while(stack.length&&stack[stack.length-1].level>=item.level)stack.pop();
    if(stack.length)stack[stack.length-1].children.push(item);else roots.push(item);
    stack.push(item);
  }
  return roots;
};
const gedChild=(node,tag)=>node?.children?.find(x=>x.tag===tag);
const gedValue=(node,tag)=>gedChild(node,tag)?.value||'';
const gedEvent=(node,tag)=>{const event=gedChild(node,tag);return {date:gedcomDateToIso(gedValue(event,'DATE')),place:gedValue(event,'PLAC')||null};};
app.get('/api/v1/trees/:treeId/json/export',auth,(req,res)=>{
  const treeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(treeId)||!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const tree=db.prepare('SELECT id,name,description,visibility,created_at FROM trees WHERE id=?').get(treeId);
  const rows=table=>db.prepare('SELECT * FROM '+table+' WHERE tree_id=?').all(treeId);
  const archives=rows('archive_documents').map(({stored_name,...doc})=>{
    const safeName=path.basename(stored_name||'');
    const filePath=path.resolve(archiveDir,safeName);
    const insideArchive=filePath.startsWith(archiveDir+path.sep);
    const exists=insideArchive&&fs.existsSync(filePath)&&fs.statSync(filePath).isFile();
    return {...doc,file_base64:exists?fs.readFileSync(filePath).toString('base64'):null,file_missing:!exists};
  });
  const backup={
    format:'genealogia-backup',
    format_version:1,
    exported_at:new Date().toISOString(),
    tree,
    data:{
      people:rows('people'),
      relationships:rows('relationships'),
      sources:rows('sources'),
      media:rows('media'),
      person_events:rows('person_events'),
      family_events:rows('family_events'),
      family_event_people:db.prepare('SELECT ep.* FROM family_event_people ep JOIN family_events e ON e.id=ep.event_id WHERE e.tree_id=?').all(treeId),
      archive_documents:archives,
      source_citations:rows('source_citations'),
      genealogy_anomaly_reviews:rows('genealogy_anomaly_reviews'),
      person_change_history:rows('person_change_history'),
      place_coordinates:rows('place_coordinates'),
      historical_places:rows('historical_places'),
      historical_place_changes:rows('historical_place_changes'),
      tree_layout:db.prepare('SELECT layout_json,updated_at FROM tree_layouts WHERE tree_id=?').get(treeId)||null
    }
  };
  const filename='genealogia-'+treeId+'-sauvegarde.json';
  res.setHeader('Content-Type','application/json; charset=utf-8');
  res.setHeader('Content-Disposition','attachment; filename="'+filename+'"');
  res.setHeader('Cache-Control','no-store');
  res.json(backup);
});

app.post('/api/v1/trees/:treeId/json/import',auth,(req,res)=>{
  const sourceTreeId=Number(req.params.treeId);
  if(!Number.isSafeInteger(sourceTreeId)||!ownsTree(sourceTreeId,req.user.id))return res.status(404).json({error:'Arbre de destination introuvable'});
  const backup=req.body?.backup;
  if(!backup||backup.format!=='genealogia-backup'||backup.format_version!==1||!backup.data||typeof backup.data!=='object')
    return res.status(400).json({error:'Fichier de sauvegarde Genealogia version 1 invalide'});
  const data=backup.data;
  const arrayKeys=['people','relationships','sources','media','person_events','family_events','family_event_people','archive_documents','source_citations','genealogy_anomaly_reviews','person_change_history','place_coordinates','historical_places','historical_place_changes'];
  for(const key of arrayKeys)if(data[key]!==undefined&&!Array.isArray(data[key]))return res.status(400).json({error:'Structure invalide pour '+key});
  const list=key=>Array.isArray(data[key])?data[key]:[];
  if(list('people').length>50000||list('archive_documents').length>2000)return res.status(413).json({error:'La sauvegarde dépasse les limites autorisées'});
  const totalArchiveBytes=list('archive_documents').reduce((sum,doc)=>sum+(typeof doc.file_base64==='string'?Math.floor(doc.file_base64.length*3/4):0),0);
  if(totalArchiveBytes>40*1024*1024)return res.status(413).json({error:'Les fichiers d’archives dépassent 40 Mo au total'});
  const maps={people:new Map(),sources:new Map(),person_events:new Map(),family_events:new Map(),archive_documents:new Map(),historical_places:new Map()};
  const createdFiles=[];
  let restored={people:0,relationships:0,sources:0,person_events:0,family_events:0,archives:0,archives_skipped:0,citations:0,historical_places:0,historical_place_changes:0};
  const insert=(table,fields,values)=>db.prepare('INSERT INTO '+table+'('+fields.join(',')+') VALUES('+fields.map(()=>'?').join(',')+')').run(...values);
  const mapped=(map,id)=>id===null||id===undefined?null:map.get(String(id))??null;
  const idOf=result=>Number(result.lastInsertRowid);
  const rows=list;
  const put=(map,oldId,newId)=>{if(oldId!==undefined&&oldId!==null)map.set(String(oldId),newId)};
  const sourceTree=backup.tree&&typeof backup.tree==='object'?backup.tree:{};
  const treeName=String(sourceTree.name||'Arbre importé').trim().slice(0,120)||'Arbre importé';
  try{
    db.exec('BEGIN');
    const treeResult=insert('trees',['owner_id','name','description','visibility'],[req.user.id,treeName+' (restauré)',String(sourceTree.description||''),'private']);
    const newTreeId=idOf(treeResult);
    for(const p of rows('people')){
      if(!p||!String(p.first_name||'').trim()||!String(p.last_name||'').trim())throw new Error('Une personne de la sauvegarde ne possède pas de prénom ou de nom');
      const result=insert('people',['tree_id','first_name','second_name','third_name','last_name','marital_name','birth_date','birth_place','death_date','death_place','gender','biography','photo_url','created_at','updated_at'],
        [newTreeId,String(p.first_name).trim(),p.second_name||'',p.third_name||'',String(p.last_name).trim(),p.marital_name||'',p.birth_date||null,p.birth_place||null,p.death_date||null,p.death_place||null,['male','female','other','unknown'].includes(p.gender)?p.gender:'unknown',p.biography||'',p.photo_url||null,p.created_at||new Date().toISOString(),p.updated_at||new Date().toISOString()]);
      put(maps.people,p.id,idOf(result));restored.people++;
    }
    for(const s of rows('sources')){
      const result=insert('sources',['tree_id','person_id','title','source_type','repository','url','reference','notes','created_at','author','publication_title','publication_date','accessed_date','confidence'],
        [newTreeId,mapped(maps.people,s.person_id),String(s.title||'Source importée'),s.source_type||'other',s.repository||null,s.url||null,s.reference||null,s.notes||'',s.created_at||new Date().toISOString(),s.author||null,s.publication_title||null,s.publication_date||null,s.accessed_date||null,s.confidence||'à vérifier']);
      put(maps.sources,s.id,idOf(result));restored.sources++;
    }
    for(const p of rows('person_events')){
      const personId=mapped(maps.people,p.person_id);if(!personId)continue;
      const result=insert('person_events',['tree_id','person_id','event_type','event_date','event_place','description','created_at'],[newTreeId,personId,String(p.event_type||'autre'),p.event_date||null,p.event_place||null,p.description||'',p.created_at||new Date().toISOString()]);
      put(maps.person_events,p.id,idOf(result));restored.person_events++;
    }
    for(const e of rows('family_events')){
      const result=insert('family_events',['tree_id','event_type','event_date','event_place','description','source_id','created_at'],[newTreeId,String(e.event_type||'autre'),e.event_date||null,e.event_place||null,e.description||'',mapped(maps.sources,e.source_id),e.created_at||new Date().toISOString()]);
      put(maps.family_events,e.id,idOf(result));restored.family_events++;
    }
    for(const rel of rows('relationships')){
      const personId=mapped(maps.people,rel.person_id),relatedId=mapped(maps.people,rel.related_person_id);
      if(!personId||!relatedId||personId===relatedId||!['parent','spouse'].includes(rel.relationship_type))continue;
      insert('relationships',['tree_id','person_id','related_person_id','relationship_type','start_date','end_date','notes'],[newTreeId,personId,relatedId,rel.relationship_type,rel.start_date||null,rel.end_date||null,rel.notes||'']);restored.relationships++;
    }
    for(const ep of rows('family_event_people')){
      const eventId=mapped(maps.family_events,ep.event_id),personId=mapped(maps.people,ep.person_id);
      if(eventId&&personId)insert('family_event_people',['event_id','person_id','role'],[eventId,personId,ep.role||'participant']);
    }
    for(const media of rows('media')){
      const personId=mapped(maps.people,media.person_id);
      if(!media.title||!media.file_url)continue;
      insert('media',['tree_id','person_id','title','media_type','file_url','description','created_at'],[newTreeId,personId,media.title,media.media_type||'document',media.file_url,media.description||'',media.created_at||new Date().toISOString()]);
    }
    for(const doc of rows('archive_documents')){
      if(typeof doc.file_base64!=='string'){restored.archives_skipped++;continue}
      const buffer=Buffer.from(doc.file_base64,'base64');
      if(!buffer.length||buffer.length>ARCHIVE_MAX_BYTES||!Object.hasOwn(ARCHIVE_MIME_TYPES,doc.mime_type)||!archiveSignatureMatches(buffer,doc.mime_type)){restored.archives_skipped++;continue}
      const personId=mapped(maps.people,doc.person_id),eventId=mapped(maps.family_events,doc.family_event_id),sourceId=mapped(maps.sources,doc.source_id);
      if(!personId&&!eventId){restored.archives_skipped++;continue}
      const extension=ARCHIVE_MIME_TYPES[doc.mime_type],storedName=randomUUID()+'.'+extension,filePath=path.join(archiveDir,storedName);
      fs.writeFileSync(filePath,buffer,{flag:'wx'});createdFiles.push(filePath);
      const originalName=path.basename(String(doc.original_name||'archive.'+extension)).replace(/[\r\n"]/g,'_').slice(0,180);
      const result=insert('archive_documents',['tree_id','person_id','family_event_id','source_id','title','original_name','mime_type','stored_name','file_size','description','is_portrait','created_at'],
        [newTreeId,personId,eventId,sourceId,String(doc.title||originalName),originalName,doc.mime_type,storedName,buffer.length,doc.description||'',doc.is_portrait?1:0,doc.created_at||new Date().toISOString()]);
      put(maps.archive_documents,doc.id,idOf(result));restored.archives++;
    }
    for(const citation of rows('source_citations')){
      const personId=mapped(maps.people,citation.person_id),sourceId=mapped(maps.sources,citation.source_id);
      if(!personId||!sourceId||!citation.claim_label)continue;
      const personEventId=mapped(maps.person_events,citation.person_event_id),familyEventId=mapped(maps.family_events,citation.family_event_id);
      insert('source_citations',['tree_id','person_id','person_event_id','family_event_id','source_id','claim_label','claim_value','evidence_type','verification_status','notes','created_at','updated_at'],
        [newTreeId,personId,personEventId,familyEventId,sourceId,citation.claim_label,citation.claim_value||'',['primaire','secondaire','indirecte'].includes(citation.evidence_type)?citation.evidence_type:'primaire',['à vérifier','corroborée','contradictoire','rejetée'].includes(citation.verification_status)?citation.verification_status:'à vérifier',citation.notes||'',citation.created_at||new Date().toISOString(),citation.updated_at||new Date().toISOString()]);
      restored.citations++;
    }
    for(const review of rows('genealogy_anomaly_reviews')){
      if(!review.fingerprint)continue;
      insert('genealogy_anomaly_reviews',['tree_id','fingerprint','status','notes','updated_at'],[newTreeId,String(review.fingerprint),['open','resolved','dismissed'].includes(review.status)?review.status:'open',review.notes||'',review.updated_at||new Date().toISOString()]);
    }
    for(const history of rows('person_change_history')){
      const personId=mapped(maps.people,history.person_id);if(!personId)continue;
      insert('person_change_history',['tree_id','person_id','changed_by','changed_fields','before_data','after_data','created_at'],[newTreeId,personId,req.user.id,history.changed_fields||'',history.before_data||'{}',history.after_data||'{}',history.created_at||new Date().toISOString()]);
    }
    for(const place of rows('place_coordinates')){
      if(!place.place_name||!Number.isFinite(Number(place.latitude))||!Number.isFinite(Number(place.longitude)))continue;
      insert('place_coordinates',['tree_id','place_name','latitude','longitude','display_name','geocoding_source','updated_at'],[newTreeId,place.place_name,Number(place.latitude),Number(place.longitude),place.display_name||'',place.geocoding_source||'manual',place.updated_at||new Date().toISOString()]);
    }
    for(const place of rows('historical_places')){
      if(!String(place.place_name||'').trim())continue;
      const result=insert('historical_places',['tree_id','place_name','place_type','country','parent_place_id','alternate_names','valid_from','valid_to','notes','source_id','latitude','longitude','created_at','updated_at'],
        [newTreeId,String(place.place_name).trim(),['country','region','department','commune','parish','locality','other'].includes(place.place_type)?place.place_type:'commune',place.country||'',null,place.alternate_names||'',place.valid_from||null,place.valid_to||null,place.notes||'',mapped(maps.sources,place.source_id),place.latitude??null,place.longitude??null,place.created_at||new Date().toISOString(),place.updated_at||new Date().toISOString()]);
      put(maps.historical_places,place.id,idOf(result));restored.historical_places++;
    }
    for(const place of rows('historical_places')){
      const newId=mapped(maps.historical_places,place.id),parentId=mapped(maps.historical_places,place.parent_place_id);
      if(newId&&parentId)db.prepare('UPDATE historical_places SET parent_place_id=? WHERE id=? AND tree_id=?').run(parentId,newId,newTreeId);
    }
    for(const change of rows('historical_place_changes')){
      const fromId=mapped(maps.historical_places,change.from_place_id),toId=mapped(maps.historical_places,change.to_place_id);
      if(!fromId||!toId)continue;
      insert('historical_place_changes',['tree_id','from_place_id','to_place_id','change_type','effective_date','notes','source_id','created_at'],[newTreeId,fromId,toId,['creation','abolition','merger','split','renamed','department_change','boundary_change'].includes(change.change_type)?change.change_type:'renamed',change.effective_date||'1900',change.notes||'',mapped(maps.sources,change.source_id),change.created_at||new Date().toISOString()]);
      restored.historical_place_changes++;
    }
    for(const person of rows('people')){
      const newId=mapped(maps.people,person.id),birthPlaceId=mapped(maps.historical_places,person.birth_historical_place_id),deathPlaceId=mapped(maps.historical_places,person.death_historical_place_id);
      if(newId)db.prepare('UPDATE people SET birth_historical_place_id=?,death_historical_place_id=? WHERE id=? AND tree_id=?').run(birthPlaceId,deathPlaceId,newId,newTreeId);
    }
    for(const event of rows('person_events')){
      const newId=mapped(maps.person_events,event.id),placeId=mapped(maps.historical_places,event.historical_place_id);
      if(newId)db.prepare('UPDATE person_events SET historical_place_id=? WHERE id=? AND tree_id=?').run(placeId,newId,newTreeId);
    }
    for(const event of rows('family_events')){
      const newId=mapped(maps.family_events,event.id),placeId=mapped(maps.historical_places,event.historical_place_id);
      if(newId)db.prepare('UPDATE family_events SET historical_place_id=? WHERE id=? AND tree_id=?').run(placeId,newId,newTreeId);
    }
    if(data.tree_layout?.layout_json){
      insert('tree_layouts',['tree_id','layout_json','updated_at'],[newTreeId,data.tree_layout.layout_json,data.tree_layout.updated_at||new Date().toISOString()]);
    }
    db.exec('COMMIT');
    res.status(201).json({message:'Restauration terminée',tree:db.prepare('SELECT * FROM trees WHERE id=?').get(newTreeId),restored});
  }catch(error){
    try{db.exec('ROLLBACK')}catch{}
    for(const filePath of createdFiles){try{fs.unlinkSync(filePath)}catch{}}
    console.error('Échec restauration JSON:',error);
    res.status(400).json({error:error.message||'La restauration a échoué'});
  }
});

app.get('/api/v1/trees/:treeId/gedcom/export',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const tree=db.prepare('SELECT * FROM trees WHERE id=?').get(req.params.treeId);
  const people=db.prepare('SELECT * FROM people WHERE tree_id=? ORDER BY id').all(req.params.treeId);
  const relationships=db.prepare('SELECT * FROM relationships WHERE tree_id=? ORDER BY id').all(req.params.treeId);
  const spousePairs=relationships.filter(x=>x.relationship_type==='spouse');
  const personEvents=db.prepare('SELECT * FROM person_events WHERE tree_id=? ORDER BY event_date,id').all(req.params.treeId);
  const individualId=id=>'@I'+id+'@';
  const parentByChild=new Map();
  for(const rel of relationships.filter(x=>x.relationship_type==='parent'))parentByChild.set(rel.related_person_id,[...(parentByChild.get(rel.related_person_id)||[]),rel.person_id]);
  const families=[],usedSpouses=new Set();
  for(const [child,rawParents] of parentByChild){
    const parents=[...new Set(rawParents)].sort((a,b)=>a-b);
    if(parents.length>=2){
      const partners=parents.slice(0,2),key=partners.join(':');
      let family=families.find(x=>x.key===key);
      if(!family){family={key,partners,children:[],union:spousePairs.find(x=>(x.person_id===partners[0]&&x.related_person_id===partners[1])||(x.person_id===partners[1]&&x.related_person_id===partners[0]))||null};families.push(family);}
      family.children.push(child);if(family.union)usedSpouses.add(family.union.id);
    }else{
      const parent=parents[0],key='parent:'+parent;let family=families.find(x=>x.key===key);
      if(!family){family={key,partners:[parent],children:[],union:null};families.push(family);}family.children.push(child);
    }
  }
  for(const rel of spousePairs.filter(x=>!usedSpouses.has(x.id)))families.push({key:'union:'+rel.id,partners:[rel.person_id,rel.related_person_id],children:[],union:rel});
  const output=['0 HEAD','1 SOUR GENEALOGIA','2 NAME Genealogia','1 GEDC','2 VERS 5.5.1','1 CHAR UTF-8','1 NOTE Export de l’arbre '+tree.name];
  for(const p of people){
    output.push('0 '+individualId(p.id)+' INDI','1 NAME '+[p.first_name,p.second_name,p.third_name].filter(Boolean).join(' ')+' /'+(p.last_name||'')+'/','1 SEX '+(p.gender==='male'?'M':p.gender==='female'?'F':'U'));
    if(p.marital_name)output.push('1 NAME '+[p.first_name,p.second_name,p.third_name].filter(Boolean).join(' ')+' /'+p.marital_name+'/','2 TYPE married');
    if(p.birth_date||p.birth_place)output.push('1 BIRT',...(p.birth_date?['2 DATE '+isoToGedcomDate(p.birth_date)]:[]),...(p.birth_place?['2 PLAC '+p.birth_place]:[]));
    if(p.death_date||p.death_place)output.push('1 DEAT',...(p.death_date?['2 DATE '+isoToGedcomDate(p.death_date)]:[]),...(p.death_place?['2 PLAC '+p.death_place]:[]));
    if(p.biography)output.push('1 NOTE '+String(p.biography).replace(/[\r\n]+/g,' '));
    const eventTags={baptême:'BAPM',résidence:'RESI',profession:'OCCU',service_militaire:'MIL',recensement:'CENS',migration:'IMMI',inhumation:'BURI',études:'EDUC',autre:'EVEN'};
    for(const ev of personEvents.filter(x=>x.person_id===p.id)){
      const tag=eventTags[ev.event_type]||'EVEN';
      output.push('1 '+tag,...(tag==='EVEN'?['2 TYPE '+ev.event_type]:[]),...(ev.event_date?['2 DATE '+isoToGedcomDate(ev.event_date)]:[]),...(ev.event_place?['2 PLAC '+ev.event_place]:[]),...(ev.description?['2 NOTE '+String(ev.description).replace(/[\r\n]+/g,' ')]:[]));
    }
  }
  families.forEach((f,i)=>{
    const husband=f.partners.find(id=>people.find(p=>p.id===id)?.gender==='male')||f.partners[0],wife=f.partners.find(id=>id!==husband);
    output.push('0 @F'+(i+1)+'@ FAM');
    if(husband)output.push('1 HUSB '+individualId(husband));
    if(wife)output.push('1 WIFE '+individualId(wife));
    if(f.union?.start_date||f.union?.notes){
      output.push('1 MARR',...(f.union.start_date?['2 DATE '+isoToGedcomDate(f.union.start_date)]:[]));
      if(f.union.notes)output.push('2 NOTE '+String(f.union.notes).replace(/[\r\n]+/g,' '));
    }
    if(f.union?.end_date)output.push('1 DIV','2 DATE '+isoToGedcomDate(f.union.end_date));
    f.children.forEach(id=>output.push('1 CHIL '+individualId(id)));
  });
  output.push('0 TRLR');
  res.setHeader('Content-Type','text/plain; charset=utf-8');
  res.setHeader('Content-Disposition','attachment; filename="genealogia-'+tree.id+'.ged"');
  res.send(output.join('\r\n'));
});
app.post('/api/v1/trees/:treeId/gedcom/import',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const text=req.body?.gedcom;
  if(typeof text!=='string'||!text.trim())return res.status(400).json({error:'Contenu GEDCOM manquant'});
  if(text.length>5_000_000)return res.status(413).json({error:'Fichier GEDCOM trop volumineux (5 Mo maximum)'});
  const records=parseGedcomRecords(text),individuals=records.filter(x=>x.tag==='INDI'),families=records.filter(x=>x.tag==='FAM');
  if(!individuals.length)return res.status(400).json({error:'Aucune personne INDI trouvée dans ce fichier GEDCOM'});
  const treeId=Number(req.params.treeId),idMap=new Map(),existing=db.prepare('SELECT * FROM people WHERE tree_id=?').all(treeId);
  let created=0,duplicates=0,links=0;
  try{
    db.exec('BEGIN');
    for(const indi of individuals){
      const name=gedValue(indi,'NAME'),parts=name.match(/^(.*?)\s*\/(.*?)\/?(?:\s.*)?$/);
      const givenNames=(parts?.[1]||name.replaceAll('/',' ')).trim().split(/\s+/).filter(Boolean),first=givenNames[0]||'Inconnu',second=givenNames[1]||'',third=givenNames.slice(2).join(' '),last=(parts?.[2]||'').trim()||'Inconnu';
      const marriedNameNode=indi.children?.find(node=>node.tag==='NAME'&&node.children?.some(child=>child.tag==='TYPE'&&child.value.toLowerCase()==='married'));
      const marriedNameParts=marriedNameNode ? marriedNameNode.value.match(/\/(.*?)\//) : null;
      const maritalName=marriedNameParts ? marriedNameParts[1].trim() : '';
      const birth=gedEvent(indi,'BIRT'),death=gedEvent(indi,'DEAT'),sex=gedValue(indi,'SEX').toUpperCase();
      const candidate=existing.find(p=>p.first_name.toLowerCase()===first.toLowerCase()&&p.last_name.toLowerCase()===last.toLowerCase()&&(p.birth_date||null)===(birth.date||null));
      if(candidate&&maritalName&&!candidate.marital_name){db.prepare('UPDATE people SET marital_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(maritalName,candidate.id);candidate.marital_name=maritalName;}
      let personId;
      if(candidate){personId=candidate.id;duplicates++;}
      else{
        const result=db.prepare('INSERT INTO people(tree_id,first_name,second_name,third_name,last_name,marital_name,birth_date,birth_place,death_date,death_place,gender,biography) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
          .run(treeId,first,second,third,last,maritalName,birth.date,birth.place,death.date,death.place,sex==='M'?'male':sex==='F'?'female':'unknown',gedValue(indi,'NOTE'));
        personId=Number(result.lastInsertRowid);created++;existing.push({id:personId,first_name:first,last_name:last,birth_date:birth.date});
      }
      
      const importedEvents=[['BAPM','baptême'],['CHR','baptême'],['OCCU','profession'],['RESI','résidence'],['MIL','service_militaire'],['CENS','recensement'],['IMMI','migration'],['EMIG','migration'],['BURI','inhumation'],['EDUC','études'],['EVEN','autre']];
      const insertEvent=db.prepare('INSERT INTO person_events(tree_id,person_id,event_type,event_date,event_place,description) SELECT ?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM person_events WHERE tree_id=? AND person_id=? AND event_type=? AND COALESCE(event_date,\'\')=COALESCE(?,\'\') AND COALESCE(event_place,\'\')=COALESCE(?,\'\') AND COALESCE(description,\'\')=COALESCE(?,\'\'))');
      for(const [tag,label] of importedEvents)for(const ev of indi.children.filter(x=>x.tag===tag)){
        const eventType=tag==='EVEN'?(gedValue(ev,'TYPE')||label):label,eventDate=gedcomDateToIso(gedValue(ev,'DATE')),eventPlace=gedValue(ev,'PLAC')||null,eventNote=gedValue(ev,'NOTE');
        insertEvent.run(treeId,personId,eventType,eventDate,eventPlace,eventNote,treeId,personId,eventType,eventDate,eventPlace,eventNote);
      }
      if(indi.pointer)idMap.set(indi.pointer,personId);
    }
    const addRelationship=db.prepare("INSERT INTO relationships(tree_id,person_id,related_person_id,relationship_type,start_date,end_date,notes) VALUES(?,?,?,?,?,?,?) ON CONFLICT(person_id,related_person_id,relationship_type) DO UPDATE SET start_date=COALESCE(excluded.start_date,relationships.start_date),end_date=COALESCE(excluded.end_date,relationships.end_date),notes=CASE WHEN excluded.notes<>'' THEN excluded.notes ELSE relationships.notes END");
    for(const family of families){
      const husband=idMap.get(gedValue(family,'HUSB')),wife=idMap.get(gedValue(family,'WIFE'));
      const marriage=gedEvent(family,'MARR'),divorce=gedEvent(family,'DIV'),familyNotes=gedValue(gedChild(family,'MARR'),'NOTE')||marriage.place||'';
      if(husband&&wife&&husband!==wife)links+=Number(addRelationship.run(treeId,husband,wife,'spouse',marriage.date,divorce.date,familyNotes).changes);
      const parents=[husband,wife].filter(Boolean);
      for(const childNode of family.children.filter(x=>x.tag==='CHIL')){
        const child=idMap.get(childNode.value);
        if(!child)continue;
        for(const parent of parents)if(parent!==child)links+=Number(addRelationship.run(treeId,parent,child,'parent').changes);
      }
    }
    db.exec('COMMIT');
    res.status(201).json({message:'Import GEDCOM terminé',persons_created:created,duplicates_skipped:duplicates,relationships_created:links});
  }catch(error){db.exec('ROLLBACK');throw error;}
});


const ARCHIVE_MAX_BYTES = 8 * 1024 * 1024;
const ARCHIVE_MIME_TYPES = {
  'application/pdf': 'pdf',
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp'
};
const archiveSignatureMatches = (buffer,mime) => {
  if(mime==='application/pdf')return buffer.subarray(0,5).toString()==='%PDF-';
  if(mime==='image/jpeg')return buffer.length>=3&&buffer[0]===0xff&&buffer[1]===0xd8&&buffer[2]===0xff;
  if(mime==='image/png')return buffer.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  if(mime==='image/webp')return buffer.length>=12&&buffer.subarray(0,4).toString()==='RIFF'&&buffer.subarray(8,12).toString()==='WEBP';
  return false;
};
app.get('/api/v1/trees/:treeId/archive-documents',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const docs=db.prepare(`SELECT d.*,p.first_name,p.last_name,e.event_type,e.event_date,s.title AS source_title
    FROM archive_documents d
    LEFT JOIN people p ON p.id=d.person_id
    LEFT JOIN family_events e ON e.id=d.family_event_id
    LEFT JOIN sources s ON s.id=d.source_id
    WHERE d.tree_id=? ORDER BY d.created_at DESC,d.id DESC`).all(req.params.treeId);
  res.json(docs.map(({stored_name,...doc})=>({...doc,download_url:'/api/v1/trees/'+req.params.treeId+'/archive-documents/'+doc.id+'/file'})));
});
app.post('/api/v1/trees/:treeId/archive-documents',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const d=req.body||{};
  if(!d.title?.trim())return res.status(400).json({error:'Le titre du document est obligatoire'});
  if(!d.original_name||!d.mime_type||!d.data_base64)return res.status(400).json({error:'Le fichier est obligatoire'});
  if(!Object.hasOwn(ARCHIVE_MIME_TYPES,d.mime_type))return res.status(400).json({error:'Format accepté : PDF, JPEG, PNG ou WEBP'});
  const personId=d.person_id?Number(d.person_id):null,eventId=d.family_event_id?Number(d.family_event_id):null,sourceId=d.source_id?Number(d.source_id):null;
  if(!personId&&!eventId)return res.status(400).json({error:'Associez le document à une personne ou à un événement familial'});
  const isPortrait=Boolean(d.is_portrait);
  if(isPortrait&&(!personId||!d.mime_type.startsWith('image/')))return res.status(400).json({error:'Un portrait doit être une image associée à une personne'});
  if(personId&&!db.prepare('SELECT id FROM people WHERE id=? AND tree_id=?').get(personId,req.params.treeId))return res.status(400).json({error:'Personne inconnue dans cet arbre'});
  if(eventId&&!db.prepare('SELECT id FROM family_events WHERE id=? AND tree_id=?').get(eventId,req.params.treeId))return res.status(400).json({error:'Événement familial inconnu dans cet arbre'});
  if(sourceId&&!db.prepare('SELECT id FROM sources WHERE id=? AND tree_id=?').get(sourceId,req.params.treeId))return res.status(400).json({error:'Source inconnue dans cet arbre'});
  if(!/^[A-Za-z0-9+/]+={0,2}$/.test(d.data_base64))return res.status(400).json({error:'Contenu du fichier invalide'});
  const buffer=Buffer.from(d.data_base64,'base64');
  if(!buffer.length||buffer.length>ARCHIVE_MAX_BYTES)return res.status(413).json({error:'La taille maximale autorisée est de 8 Mo'});
  if(!archiveSignatureMatches(buffer,d.mime_type))return res.status(400).json({error:'Le contenu du fichier ne correspond pas au format annoncé'});
  const originalName=String(d.original_name).replace(/\\/g,'/').split('/').pop().replace(/[\r\n"]/g,'_').slice(0,180)||'document';
  const storedName=randomUUID()+'.'+ARCHIVE_MIME_TYPES[d.mime_type];
  const filePath=path.join(archiveDir,storedName);
  fs.writeFileSync(filePath,buffer,{flag:'wx'});
  try{
    const result=db.prepare(`INSERT INTO archive_documents(tree_id,person_id,family_event_id,source_id,title,original_name,mime_type,stored_name,file_size,description,is_portrait)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)`).run(req.params.treeId,personId,eventId,sourceId,d.title.trim(),originalName,d.mime_type,storedName,buffer.length,d.description||'',isPortrait?1:0);
    if(isPortrait)db.prepare('UPDATE archive_documents SET is_portrait=0 WHERE tree_id=? AND person_id=? AND id<>?').run(req.params.treeId,personId,result.lastInsertRowid);
    const doc=db.prepare('SELECT id,tree_id,person_id,family_event_id,source_id,title,original_name,mime_type,file_size,description,created_at FROM archive_documents WHERE id=?').get(result.lastInsertRowid);
    res.status(201).json({...doc,download_url:'/api/v1/trees/'+req.params.treeId+'/archive-documents/'+doc.id+'/file'});
  }catch(error){fs.unlinkSync(filePath);throw error;}
});
app.get('/api/v1/trees/:treeId/archive-documents/:documentId/file',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const doc=db.prepare('SELECT * FROM archive_documents WHERE id=? AND tree_id=?').get(req.params.documentId,req.params.treeId);
  if(!doc)return res.status(404).json({error:'Document introuvable'});
  const filePath=path.join(archiveDir,doc.stored_name);
  if(!fs.existsSync(filePath))return res.status(404).json({error:'Fichier d’archive manquant sur le serveur'});
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Content-Type',doc.mime_type);
  res.setHeader('Content-Disposition',`attachment; filename*=UTF-8''${encodeURIComponent(doc.original_name)}`);
  res.sendFile(filePath);
});
app.put('/api/v1/trees/:treeId/archive-documents/:documentId/portrait',auth,(req,res)=>{
  const treeId=req.params.treeId,documentId=Number(req.params.documentId);
  if(!ownsTree(treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const doc=db.prepare("SELECT id,person_id,mime_type FROM archive_documents WHERE id=? AND tree_id=?").get(documentId,treeId);
  if(!doc||!doc.person_id)return res.status(404).json({error:'Photographie associée à une personne introuvable'});
  if(!doc.mime_type.startsWith('image/'))return res.status(400).json({error:'Seules les images peuvent être des portraits'});
  db.exec('BEGIN');
  try{
    db.prepare('UPDATE archive_documents SET is_portrait=0 WHERE tree_id=? AND person_id=?').run(treeId,doc.person_id);
    db.prepare('UPDATE archive_documents SET is_portrait=1 WHERE id=? AND tree_id=?').run(documentId,treeId);
    db.exec('COMMIT');
  }catch(error){db.exec('ROLLBACK');throw error;}
  res.json({success:true,document_id:documentId});
});
app.delete('/api/v1/trees/:treeId/archive-documents/:documentId',auth,(req,res)=>{
  if(!ownsTree(req.params.treeId,req.user.id))return res.status(404).json({error:'Arbre introuvable'});
  const doc=db.prepare('SELECT stored_name FROM archive_documents WHERE id=? AND tree_id=?').get(req.params.documentId,req.params.treeId);
  if(!doc)return res.status(404).json({error:'Document introuvable'});
  db.prepare('DELETE FROM archive_documents WHERE id=? AND tree_id=?').run(req.params.documentId,req.params.treeId);
  try{fs.unlinkSync(path.join(archiveDir,doc.stored_name));}catch(error){if(error.code!=='ENOENT')throw error;}
  res.status(204).end();
});
app.use((err,_req,res,_next)=>{ console.error(err); if(err?.type==='entity.too.large')return res.status(413).json({error:'Sauvegarde trop volumineuse (60 Mo maximum)'}); res.status(500).json({error:'Erreur interne du serveur'}); });
app.listen(PORT,()=>console.log(`Genealogia API disponible sur http://localhost:${PORT}`));
