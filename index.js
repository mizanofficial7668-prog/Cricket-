const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const WEB_DIR = path.join(__dirname, '../web');
const dbFile = process.env.DB_FILE || path.join(__dirname, 'data', 'cricketlivepro.sqlite');
fs.mkdirSync(path.dirname(path.resolve(dbFile)), { recursive: true });
const db = new Database(dbFile);
const SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_SECRET_BEFORE_DEPLOYMENT';
if (process.env.NODE_ENV === 'production' && SECRET === 'CHANGE_THIS_SECRET_BEFORE_DEPLOYMENT') {
  throw new Error('Production start blocked: set a strong JWT_SECRET environment variable.');
}
if (process.env.NODE_ENV === 'production' && !process.env.ADMIN_PASSWORD) {
  throw new Error('Production first start blocked: set ADMIN_PASSWORD to create the initial admin account.');
}
const allowedOrigins = (process.env.CORS_ORIGIN || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({ origin: allowedOrigins.length ? allowedOrigins : true }));
app.use(express.json({ limit: '1mb' }));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'SCORER', tournament_id INTEGER);
CREATE TABLE IF NOT EXISTS tournaments(id INTEGER PRIMARY KEY, name TEXT NOT NULL, season TEXT, format TEXT NOT NULL, venue TEXT, status TEXT DEFAULT 'Upcoming', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, tournament_id INTEGER NOT NULL, name TEXT NOT NULL, UNIQUE(tournament_id,name));
CREATE TABLE IF NOT EXISTS players(id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL, name TEXT NOT NULL, jersey TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS matches(id INTEGER PRIMARY KEY, tournament_id INTEGER NOT NULL, team1_id INTEGER NOT NULL, team2_id INTEGER NOT NULL, match_date TEXT, overs INTEGER NOT NULL, status TEXT DEFAULT 'Upcoming', runs1 INTEGER DEFAULT 0, wickets1 INTEGER DEFAULT 0, balls1 INTEGER DEFAULT 0, runs2 INTEGER DEFAULT 0, wickets2 INTEGER DEFAULT 0, balls2 INTEGER DEFAULT 0, batting_innings INTEGER DEFAULT 1, result TEXT);
CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY, match_id INTEGER NOT NULL, innings INTEGER NOT NULL, over_no INTEGER NOT NULL, ball_no INTEGER NOT NULL, batter_runs INTEGER DEFAULT 0, extra_runs INTEGER DEFAULT 0, wicket INTEGER DEFAULT 0, note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
const count=db.prepare('SELECT COUNT(*) n FROM users').get().n;
if (!count) {
  const initialPassword = process.env.ADMIN_PASSWORD || 'ChangeMe123!';
  if (process.env.NODE_ENV === 'production' && !process.env.ADMIN_PASSWORD) throw new Error('Set ADMIN_PASSWORD before first production start.');
  db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run('admin', bcrypt.hashSync(initialPassword, 12), 'SUPER_ADMIN');
  console.log('Initial Super Admin created. Username: admin');
  if (process.env.NODE_ENV !== 'production' && !process.env.ADMIN_PASSWORD) console.warn('DEVELOPMENT ONLY default password is ChangeMe123! — change it before use.');
}
function auth(req,res,next){try{const h=req.headers.authorization||'';const p=jwt.verify(h.replace(/^Bearer /,''),SECRET);req.user=p;next()}catch(e){res.status(401).json({error:'Login required'});}}
function roles(...r){return (req,res,next)=>r.includes(req.user.role)?next():res.status(403).json({error:'Permission denied'});}
function scope(req,sql,args=[]){if(req.user.role==='SUPER_ADMIN')return db.prepare(sql).all(...args);return db.prepare(sql).all(...args,req.user.tournament_id);}
app.post('/api/login',(req,res)=>{const {username,password}=req.body||{};const u=db.prepare('SELECT * FROM users WHERE username=?').get(username);if(!u||!bcrypt.compareSync(password||'',u.password))return res.status(401).json({error:'Invalid username or password'});const token=jwt.sign({id:u.id,username:u.username,role:u.role,tournament_id:u.tournament_id},SECRET,{expiresIn:'12h'});res.json({token,user:{username:u.username,role:u.role,tournament_id:u.tournament_id}})});
app.get('/api/me',auth,(req,res)=>res.json(req.user));
app.get('/api/tournaments',auth,(req,res)=>{const rows=req.user.role==='SUPER_ADMIN'?db.prepare('SELECT * FROM tournaments ORDER BY id DESC').all():db.prepare('SELECT * FROM tournaments WHERE id=?').all(req.user.tournament_id);res.json(rows)});
app.post('/api/tournaments',auth,roles('SUPER_ADMIN'),(req,res)=>{const {name,season,format='T10',venue=''}=req.body; if(!name)return res.status(400).json({error:'Name required'});const x=db.prepare('INSERT INTO tournaments(name,season,format,venue) VALUES(?,?,?,?)').run(name,season,format,venue);res.json({id:x.lastInsertRowid})});
app.patch('/api/tournaments/:id',auth,roles('SUPER_ADMIN'),(req,res)=>{const {name,season,format,venue,status}=req.body;db.prepare('UPDATE tournaments SET name=COALESCE(?,name),season=COALESCE(?,season),format=COALESCE(?,format),venue=COALESCE(?,venue),status=COALESCE(?,status) WHERE id=?').run(name,season,format,venue,status,req.params.id);res.json({ok:true})});
app.delete('/api/tournaments/:id',auth,roles('SUPER_ADMIN'),(req,res)=>{db.prepare('DELETE FROM tournaments WHERE id=?').run(req.params.id);res.json({ok:true})});
app.get('/api/teams',auth,(req,res)=>{const id=req.query.tournament_id||req.user.tournament_id;res.json(db.prepare('SELECT t.*, (SELECT COUNT(*) FROM players p WHERE p.team_id=t.id) player_count FROM teams t WHERE t.tournament_id=? ORDER BY t.name').all(id))});
app.post('/api/teams',auth,(req,res)=>{const {name,tournament_id}=req.body;const tid=req.user.role==='SUPER_ADMIN'?tournament_id:req.user.tournament_id;if(!name||!tid)return res.status(400).json({error:'Team and tournament required'});const x=db.prepare('INSERT INTO teams(tournament_id,name) VALUES(?,?)').run(tid,name);res.json({id:x.lastInsertRowid})});
app.delete('/api/teams/:id',auth,roles('SUPER_ADMIN','TOURNAMENT_ADMIN'),(req,res)=>{db.prepare('DELETE FROM teams WHERE id=?').run(req.params.id);res.json({ok:true})});
app.get('/api/players',auth,(req,res)=>res.json(db.prepare('SELECT p.*,t.name team_name FROM players p JOIN teams t ON t.id=p.team_id WHERE t.tournament_id=? ORDER BY t.name,p.name').all(req.query.tournament_id||req.user.tournament_id)));
app.post('/api/players',auth,roles('SUPER_ADMIN','TOURNAMENT_ADMIN'),(req,res)=>{const {team_id,name,jersey,role}=req.body;if(!team_id||!name)return res.status(400).json({error:'Team and player required'});const x=db.prepare('INSERT INTO players(team_id,name,jersey,role) VALUES(?,?,?,?)').run(team_id,name,jersey,role);res.json({id:x.lastInsertRowid})});
app.get('/api/matches',auth,(req,res)=>{const tid=req.query.tournament_id||req.user.tournament_id;res.json(db.prepare(`SELECT m.*,a.name team1,b.name team2,t.name tournament FROM matches m JOIN teams a ON a.id=m.team1_id JOIN teams b ON b.id=m.team2_id JOIN tournaments t ON t.id=m.tournament_id WHERE m.tournament_id=? ORDER BY m.match_date DESC`).all(tid))});
app.post('/api/matches',auth,roles('SUPER_ADMIN','TOURNAMENT_ADMIN'),(req,res)=>{const {tournament_id,team1_id,team2_id,match_date,overs}=req.body;if(!tournament_id||!team1_id||!team2_id||team1_id===team2_id||![10,20].includes(Number(overs)))return res.status(400).json({error:'Valid match details required'});const x=db.prepare('INSERT INTO matches(tournament_id,team1_id,team2_id,match_date,overs) VALUES(?,?,?,?,?)').run(tournament_id,team1_id,team2_id,match_date,overs);res.json({id:x.lastInsertRowid})});
const scoreTx=db.transaction((m,inn,run,extra,wicket,note)=>{const key=inn===1?'1':'2';const total=run+extra;let balls=extra===0?1:0;db.prepare(`UPDATE matches SET runs${key}=runs${key}+?, wickets${key}=wickets${key}+?, balls${key}=balls${key}+?, status='Live' WHERE id=?`).run(total,wicket?1:0,balls,m.id);const b=db.prepare(`SELECT balls${key} n FROM matches WHERE id=?`).get(m.id).n;db.prepare('INSERT INTO deliveries(match_id,innings,over_no,ball_no,batter_runs,extra_runs,wicket,note) VALUES(?,?,?,?,?,?,?,?)').run(m.id,inn,Math.floor(b/6),b%6,run,extra,wicket?1:0,note||'');});
app.post('/api/matches/:id/deliveries',auth,roles('SUPER_ADMIN','TOURNAMENT_ADMIN','SCORER'),(req,res)=>{const m=db.prepare('SELECT * FROM matches WHERE id=?').get(req.params.id);if(!m)return res.status(404).json({error:'Match not found'});const {innings=1,runs=0,extras=0,wicket=false,note=''}=req.body; if(![1,2].includes(Number(innings))||runs<0||extras<0)return res.status(400).json({error:'Invalid delivery'});scoreTx(m,Number(innings),Number(runs),Number(extras),!!wicket,note);res.json(db.prepare('SELECT * FROM matches WHERE id=?').get(m.id))});
app.post('/api/matches/:id/status',auth,roles('SUPER_ADMIN','TOURNAMENT_ADMIN'),(req,res)=>{const {status,result}=req.body;if(!['Upcoming','Live','Completed','Abandoned'].includes(status))return res.status(400).json({error:'Invalid status'});db.prepare('UPDATE matches SET status=?,result=COALESCE(?,result) WHERE id=?').run(status,result,req.params.id);res.json({ok:true})});
app.get('/api/points/:tournamentId',auth,(req,res)=>{const rows=db.prepare(`SELECT t.id,t.name,COUNT(m.id) played,SUM(CASE WHEN m.status='Completed' AND m.result LIKE '%'||t.name||'%' THEN 1 ELSE 0 END) won FROM teams t LEFT JOIN matches m ON (m.team1_id=t.id OR m.team2_id=t.id) AND m.status='Completed' WHERE t.tournament_id=? GROUP BY t.id ORDER BY won DESC`).all(req.params.tournamentId);res.json(rows.map(x=>({...x,points:x.won*2})))});
app.post('/api/users',auth,roles('SUPER_ADMIN'),(req,res)=>{const {username,password,role,tournament_id}=req.body;if(!username||!password||!['TOURNAMENT_ADMIN','SCORER'].includes(role))return res.status(400).json({error:'Invalid user'});const x=db.prepare('INSERT INTO users(username,password,role,tournament_id) VALUES(?,?,?,?)').run(username,bcrypt.hashSync(password,10),role,tournament_id||null);res.json({id:x.lastInsertRowid})});
app.get('/api/users',auth,roles('SUPER_ADMIN'),(req,res)=>res.json(db.prepare('SELECT id,username,role,tournament_id FROM users ORDER BY id').all()));
app.get('/api/health',(req,res)=>res.json({ok:true,app:'CricketLive Pro'}));
// Keep unknown API requests as JSON so the frontend never receives an HTML page for /api/* routes.
app.use('/api', (req, res) => res.status(404).json({ error: 'API endpoint not found' }));

// Serve the existing CricketLive Pro web dashboard.
app.use(express.static(WEB_DIR));
app.get('/', (req, res) =\> res.sendFile(path.join(WEB\_DIR, 'index.html'));

app.get('*', (req, res) => {
  const indexFile = path.join(WEB_DIR, 'index.html');
  if (fs.existsSync(indexFile)) return res.sendFile(indexFile);
  return res.status(404).send('CricketLive Pro web dashboard not found.');
});

// Consistent JSON error responses for API calls.
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  if (req.path.startsWith('/api/')) return res.status(500).json({ error: 'Internal server error' });
  return res.status(500).send('Internal server error');
});

const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`CricketLive Pro server listening on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/api/health`);
});
process.on('SIGTERM', () => server.close(() => { db.close(); process.exit(0); }));
process.on('SIGINT', () => server.close(() => { db.close(); process.exit(0); }));
