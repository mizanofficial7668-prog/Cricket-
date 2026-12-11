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

const DB_FILE = process.env.DB_FILE ||
  path.join(__dirname, 'data', 'cricketlivepro.sqlite');

fs.mkdirSync(path.dirname(path.resolve(DB_FILE)), {
  recursive: true
});

const SECRET = process.env.JWT_SECRET;

if (!SECRET) {
  throw new Error('JWT_SECRET environment variable is required.');
}

if (!process.env.ADMIN_PASSWORD) {
  throw new Error('ADMIN_PASSWORD environment variable is required.');
}

const db = new Database(DB_FILE);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

app.use(cors({
  origin: process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(',').map(x => x.trim())
    : true
}));

app.use(express.json({ limit: '1mb' }));

// DATABASE
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'SCORER',
 tournament_id INTEGER
);

CREATE TABLE IF NOT EXISTS tournaments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 season TEXT,
 format TEXT NOT NULL,
 venue TEXT,
 status TEXT DEFAULT 'Upcoming',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teams (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 tournament_id INTEGER NOT NULL,
 name TEXT NOT NULL,
 UNIQUE(tournament_id,name)
);

CREATE TABLE IF NOT EXISTS players (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 team_id INTEGER NOT NULL,
 name TEXT NOT NULL,
 jersey TEXT,
 role TEXT
);

CREATE TABLE IF NOT EXISTS matches (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 tournament_id INTEGER NOT NULL,
 team1_id INTEGER NOT NULL,
 team2_id INTEGER NOT NULL,
 match_date TEXT,
 overs INTEGER NOT NULL,
 status TEXT DEFAULT 'Upcoming',
 runs1 INTEGER DEFAULT 0,
 wickets1 INTEGER DEFAULT 0,
 balls1 INTEGER DEFAULT 0,
 runs2 INTEGER DEFAULT 0,
 wickets2 INTEGER DEFAULT 0,
 balls2 INTEGER DEFAULT 0,
 batting_innings INTEGER DEFAULT 1,
 result TEXT
);

CREATE TABLE IF NOT EXISTS deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 match_id INTEGER NOT NULL,
 innings INTEGER NOT NULL,
 over_no INTEGER NOT NULL,
 ball_no INTEGER NOT NULL,
 batter_runs INTEGER DEFAULT 0,
 extra_runs INTEGER DEFAULT 0,
 wicket INTEGER DEFAULT 0,
 note TEXT,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

// INITIAL ADMIN
const userCount = db.prepare(
  'SELECT COUNT(*) AS total FROM users'
).get().total;

if (userCount === 0) {
  db.prepare(`
    INSERT INTO users(username,password,role)
    VALUES(?,?,?)
  `).run(
    'admin',
    bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12),
    'SUPER_ADMIN'
  );

  console.log('Initial Admin created: admin');
}

// AUTHENTICATION
function auth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.replace(/^Bearer /, '');

    const decoded = jwt.verify(token, SECRET);

    const currentUser = db.prepare(
      'SELECT id, username, role, tournament_id FROM users WHERE id=?'
    ).get(decoded.id);

    if (!currentUser) {
      return res.status(401).json({ error: 'User not found' });
    }

    req.user = currentUser;
    next();

  } catch (error) {
    res.status(401).json({ error: 'Login required' });
  }
}

function roles(...allowed) {
  return (req, res, next) => {
    if (!allowed.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Permission denied'
      });
    }
    next();
  };
}

function canAccessTournament(req, id) {
  return req.user.role === 'SUPER_ADMIN' ||
    Number(req.user.tournament_id) === Number(id);
}

function tournamentAccess(req, res, next) {
  const id = Number(
    req.params.tournamentId ||
    req.body.tournament_id ||
    req.query.tournament_id ||
    req.user.tournament_id
  );

  if (!id || !canAccessTournament(req, id)) {
    return res.status(403).json({
      error: 'Tournament access denied'
    });
  }

  req.tournamentId = id;
  next();
}

// LOGIN
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};

  const user = db.prepare(
    'SELECT * FROM users WHERE username=?'
  ).get(username);

  if (!user || !bcrypt.compareSync(password || '', user.password)) {
    return res.status(401).json({
      error: 'Invalid username or password'
    });
  }

  const token = jwt.sign({
    id: user.id
  }, SECRET, { expiresIn: '12h' });

  res.json({
    token,
    user: {
      username: user.username,
      role: user.role,
      tournament_id: user.tournament_id
    }
  });
});

app.get('/api/me', auth, (req, res) => {
  res.json(req.user);
});

// TOURNAMENTS
app.get('/api/tournaments', auth, (req, res) => {
  const rows = req.user.role === 'SUPER_ADMIN'
    ? db.prepare('SELECT * FROM tournaments ORDER BY id DESC').all()
    : db.prepare(
        'SELECT * FROM tournaments WHERE id=?'
      ).all(req.user.tournament_id);

  res.json(rows);
});

app.post('/api/tournaments', auth, roles('SUPER_ADMIN'), (req, res) => {
  const { name, season, format = 'T10', venue = '' } = req.body;

  if (!name) {
    return res.status(400).json({ error: 'Name required' });
  }

  const result = db.prepare(`
    INSERT INTO tournaments(name,season,format,venue)
    VALUES(?,?,?,?)
  `).run(name, season, format, venue);

  res.json({ id: result.lastInsertRowid });
});

app.patch('/api/tournaments/:id', auth, roles('SUPER_ADMIN'), (req, res) => {
  const { name, season, format, venue, status } = req.body;

  db.prepare(`
    UPDATE tournaments SET
    name=COALESCE(?,name),
    season=COALESCE(?,season),
    format=COALESCE(?,format),
    venue=COALESCE(?,venue),
    status=COALESCE(?,status)
    WHERE id=?
  `).run(name, season, format, venue, status, req.params.id);

  res.json({ ok: true });
});

app.delete('/api/tournaments/:id', auth, roles('SUPER_ADMIN'), (req, res) => {
  const id = Number(req.params.id);

  const remove = db.transaction(() => {
    const matches = db.prepare(
      'SELECT id FROM matches WHERE tournament_id=?'
    ).all(id);

    for (const match of matches) {
      db.prepare('DELETE FROM deliveries WHERE match_id=?').run(match.id);
    }

    const teams = db.prepare(
      'SELECT id FROM teams WHERE tournament_id=?'
    ).all(id);

    for (const team of teams) {
      db.prepare('DELETE FROM players WHERE team_id=?').run(team.id);
    }

    db.prepare('DELETE FROM matches WHERE tournament_id=?').run(id);
    db.prepare('DELETE FROM teams WHERE tournament_id=?').run(id);
    db.prepare('DELETE FROM users WHERE tournament_id=?').run(id);
    db.prepare('DELETE FROM tournaments WHERE id=?').run(id);
  });

  remove();

  res.json({ ok: true });
});

// TEAMS
app.get('/api/teams', auth, (req, res) => {
  const id = Number(req.query.tournament_id || req.user.tournament_id);

  if (!id || !canAccessTournament(req, id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  const rows = db.prepare(`
    SELECT t.*,
    (SELECT COUNT(*) FROM players p WHERE p.team_id=t.id) AS player_count
    FROM teams t
    WHERE t.tournament_id=?
    ORDER BY t.name
  `).all(id);

  res.json(rows);
});

app.post('/api/teams', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN'), (req, res) => {
  const { name, tournament_id } = req.body;
  const id = req.user.role === 'SUPER_ADMIN'
    ? Number(tournament_id)
    : req.user.tournament_id;

  if (!name || !id || !canAccessTournament(req, id)) {
    return res.status(400).json({ error: 'Invalid team details' });
  }

  const result = db.prepare(
    'INSERT INTO teams(tournament_id,name) VALUES(?,?)'
  ).run(id, name);

  res.json({ id: result.lastInsertRowid });
});

app.delete('/api/teams/:id', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN'), (req, res) => {
  const team = db.prepare(
    'SELECT * FROM teams WHERE id=?'
  ).get(req.params.id);

  if (!team) return res.status(404).json({ error: 'Team not found' });

  if (!canAccessTournament(req, team.tournament_id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  db.prepare('DELETE FROM players WHERE team_id=?').run(team.id);
  db.prepare('DELETE FROM teams WHERE id=?').run(team.id);

  res.json({ ok: true });
});

// PLAYERS
app.get('/api/players', auth, (req, res) => {
  const id = Number(req.query.tournament_id || req.user.tournament_id);

  if (!id || !canAccessTournament(req, id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  res.json(db.prepare(`
    SELECT p.*,t.name AS team_name
    FROM players p
    JOIN teams t ON t.id=p.team_id
    WHERE t.tournament_id=?
    ORDER BY t.name,p.name
  `).all(id));
});

app.post('/api/players', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN'), (req, res) => {
  const { team_id, name, jersey, role } = req.body;

  const team = db.prepare(
    'SELECT * FROM teams WHERE id=?'
  ).get(team_id);

  if (!team || !name || !canAccessTournament(req, team.tournament_id)) {
    return res.status(403).json({ error: 'Invalid team access' });
  }

  const result = db.prepare(`
    INSERT INTO players(team_id,name,jersey,role)
    VALUES(?,?,?,?)
  `).run(team_id, name, jersey, role);

  res.json({ id: result.lastInsertRowid });
});

// MATCHES
app.get('/api/matches', auth, (req, res) => {
  const id = Number(req.query.tournament_id || req.user.tournament_id);

  if (!id || !canAccessTournament(req, id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  res.json(db.prepare(`
    SELECT m.*,a.name AS team1,b.name AS team2,t.name AS tournament
    FROM matches m
    JOIN teams a ON a.id=m.team1_id
    JOIN teams b ON b.id=m.team2_id
    JOIN tournaments t ON t.id=m.tournament_id
    WHERE m.tournament_id=?
    ORDER BY m.match_date DESC
  `).all(id));
});

app.post('/api/matches', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN'), (req, res) => {
  const {
    tournament_id,
    team1_id,
    team2_id,
    match_date,
    overs
  } = req.body;

  const tid = Number(
    req.user.role === 'SUPER_ADMIN'
      ? tournament_id
      : req.user.tournament_id
  );

  if (!tid || !canAccessTournament(req, tid) ||
      !team1_id || !team2_id ||
      Number(team1_id) === Number(team2_id) ||
      ![10, 20].includes(Number(overs))) {
    return res.status(400).json({ error: 'Invalid match details' });
  }

  const teams = db.prepare(`
    SELECT COUNT(*) AS total FROM teams
    WHERE tournament_id=? AND id IN (?,?)
  `).get(tid, team1_id, team2_id);

  if (teams.total !== 2) {
    return res.status(400).json({ error: 'Teams must belong to tournament' });
  }

  const result = db.prepare(`
    INSERT INTO matches(tournament_id,team1_id,team2_id,match_date,overs)
    VALUES(?,?,?,?,?)
  `).run(tid, team1_id, team2_id, match_date, Number(overs));

  res.json({ id: result.lastInsertRowid });
});

// LIVE SCORING
const scoreDelivery = db.transaction((match, innings, runs, extras, wicket, note) => {
  const key = innings === 1 ? '1' : '2';

  const total = runs + extras;

  // Legal ball: extras are not legal by default.
  // Use note "LEGAL_EXTRA" only for legal-ball extras.
  const legalBall = extras === 0 ||
    String(note).includes('LEGAL_EXTRA');

  db.prepare(`
    UPDATE matches SET
      runs${key}=runs${key}+?,
      wickets${key}=wickets${key}+?,
      balls${key}=balls${key}+?,
      status='Live'
    WHERE id=?
  `).run(total, wicket ? 1 : 0, legalBall ? 1 : 0, match.id);

  const current = db.prepare(
    `SELECT balls${key} AS balls FROM matches WHERE id=?`
  ).get(match.id);

  db.prepare(`
    INSERT INTO deliveries(
      match_id,innings,over_no,ball_no,
      batter_runs,extra_runs,wicket,note
    ) VALUES(?,?,?,?,?,?,?,?)
  `).run(
    match.id,
    innings,
    Math.floor(current.balls / 6),
    current.balls % 6,
    runs,
    extras,
    wicket ? 1 : 0,
    note || ''
  );
});

app.post('/api/matches/:id/deliveries', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN', 'SCORER'), (req, res) => {
  const match = db.prepare(
    'SELECT * FROM matches WHERE id=?'
  ).get(req.params.id);

  if (!match) {
    return res.status(404).json({ error: 'Match not found' });
  }

  if (!canAccessTournament(req, match.tournament_id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  const {
    innings = 1,
    runs = 0,
    extras = 0,
    wicket = false,
    note = ''
  } = req.body;

  if (![1, 2].includes(Number(innings)) ||
      !Number.isInteger(Number(runs)) ||
      !Number.isInteger(Number(extras)) ||
      Number(runs) < 0 || Number(extras) < 0 ||
      match.status === 'Completed' ||
      match.status === 'Abandoned') {
    return res.status(400).json({ error: 'Invalid delivery' });
  }

  if (innings === 2 && match.batting_innings === 1) {
    db.prepare('UPDATE matches SET batting_innings=2 WHERE id=?')
      .run(match.id);
  }

  scoreDelivery(
    match,
    Number(innings),
    Number(runs),
    Number(extras),
    Boolean(wicket),
    note
  );

  res.json(db.prepare(
    'SELECT * FROM matches WHERE id=?'
  ).get(match.id));
});

// MATCH STATUS
app.post('/api/matches/:id/status', auth, roles('SUPER_ADMIN', 'TOURNAMENT_ADMIN'), (req, res) => {
  const match = db.prepare(
    'SELECT * FROM matches WHERE id=?'
  ).get(req.params.id);

  if (!match) return res.status(404).json({ error: 'Match not found' });

  if (!canAccessTournament(req, match.tournament_id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  const { status, result } = req.body;

  if (!['Upcoming', 'Live', 'Completed', 'Abandoned'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }

  db.prepare(`
    UPDATE matches SET status=?,result=COALESCE(?,result)
    WHERE id=?
  `).run(status, result, match.id);

  res.json({ ok: true });
});

// DELIVERIES HISTORY
app.get('/api/matches/:id/deliveries', auth, (req, res) => {
  const match = db.prepare(
    'SELECT * FROM matches WHERE id=?'
  ).get(req.params.id);

  if (!match) return res.status(404).json({ error: 'Match not found' });

  if (!canAccessTournament(req, match.tournament_id)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  res.json(db.prepare(`
    SELECT * FROM deliveries
    WHERE match_id=?
    ORDER BY innings,id
  `).all(match.id));
});

// POINTS TABLE
app.get('/api/points/:tournamentId', auth, (req, res) => {
  const tid = Number(req.params.tournamentId);

  if (!canAccessTournament(req, tid)) {
    return res.status(403).json({ error: 'Access denied' });
  }

  const rows = db.prepare(`
    SELECT
      t.id,
      t.name,
      COUNT(CASE WHEN m.status='Completed' THEN 1 END) AS played,
      SUM(
        CASE WHEN m.status='Completed'
        AND m.result LIKE '%' || t.name || '%'
        THEN 1 ELSE 0 END
      ) AS won
    FROM teams t
    LEFT JOIN matches m
      ON (m.team1_id=t.id OR m.team2_id=t.id)
      AND m.status='Completed'
    WHERE t.tournament_id=?
    GROUP BY t.id
    ORDER BY won DESC,t.name
  `).all(tid);

  res.json(rows.map(team => ({
    ...team,
    won: team.won || 0,
    points: (team.won || 0) * 2
  })));
});

// USER MANAGEMENT
app.post('/api/users', auth, roles('SUPER_ADMIN'), (req, res) => {
  const { username, password, role, tournament_id } = req.body;

  if (!username || !password ||
      password.length < 8 ||
      !['TOURNAMENT_ADMIN', 'SCORER'].includes(role)) {
    return res.status(400).json({ error: 'Invalid user details' });
  }

  if (tournament_id && !db.prepare(
    'SELECT id FROM tournaments WHERE id=?'
  ).get(tournament_id)) {
    return res.status(400).json({ error: 'Tournament not found' });
  }

  const result = db.prepare(`
    INSERT INTO users(username,password,role,tournament_id)
    VALUES(?,?,?,?)
  `).run(
    username,
    bcrypt.hashSync(password, 12),
    role,
    tournament_id || null
  );

  res.json({ id: result.lastInsertRowid });
});

app.get('/api/users', auth, roles('SUPER_ADMIN'), (req, res) => {
  res.json(db.prepare(`
    SELECT id,username,role,tournament_id
    FROM users ORDER BY id
  `).all());
});

// HEALTH CHECK
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    app: 'CricketLive Pro',
    status: 'Running'
  });
});

// UNKNOWN API
app.use('/api', (req, res) => {
  res.status(404).json({
    error: 'API endpoint not found'
  });
});

// FRONTEND
app.use(express.static(WEB_DIR));

app.get('/', (req, res) => {
  const indexFile = path.join(WEB_DIR, 'index.html');

  if (fs.existsSync(indexFile)) {
    return res.sendFile(indexFile);
  }

  res.status(404).send('CricketLive Pro dashboard not found.');
});

app.get('*', (req, res) => {
  const indexFile = path.join(WEB_DIR, 'index.html');

  if (fs.existsSync(indexFile)) {
    return res.sendFile(indexFile);
  }

  res.status(404).send('Web dashboard not found.');
});

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error(err);

  if (res.headersSent) return next(err);

  if (req.path.startsWith('/api/')) {
    return res.status(500).json({
      error: 'Internal server error'
    });
  }

  res.status(500).send('Internal server error');
});

// START SERVER
const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`CricketLive Pro running on port ${PORT}`);
  console.log(`Health: /api/health`);
});

// SHUTDOWN
function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
