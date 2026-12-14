const express = require('express'), { Pool } = require('pg'), jwt = require('jsonwebtoken'), crypto = require('crypto'), path = require('path');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === '1' ? { rejectUnauthorized: false } : false });
const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const SPORTS = ['football', 'padel', 'badminton'], LEVELS = ['beginner', 'intermediate', 'advanced'];
const app = express(); app.use(express.json()); app.use(express.static(path.join(__dirname, 'public')));

const q = (s, p) => pool.query(s, p).then(r => r.rows);
const one = async (s, p) => (await q(s, p))[0];
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const wrap = f => (req, res) => f(req, res).catch(e => { console.error(e); bad(res, 'Server error', 500); });
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
const verify = (pw, h) => { const a = Buffer.from(hash(pw, h.split(':')[0])), b = Buffer.from(h); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const ageOf = d => Math.floor((Date.now() - new Date(d)) / 31557600000);
const band = a => a < 18 ? '15-17' : a < 30 ? '18-29' : a < 40 ? '30-39' : a < 50 ? '40-49' : '50+';
const token = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' });
const auth = (req, res, next) => { try { req.uid = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET).id; next(); } catch { bad(res, 'Please log in', 401); } };
const me = req => one('select * from users where id=$1', [req.uid]);

q(`create table if not exists users(id serial primary key,name text not null,phone text unique not null,pass text not null,dob date not null,city text not null,sports jsonb default '{}',created_at timestamptz default now());
create table if not exists friendships(a int references users(id),b int references users(id),status text default 'pending',primary key(a,b));
create table if not exists teams(id serial primary key,name text not null,sport text not null,captain int references users(id));
create table if not exists team_members(team_id int references teams(id) on delete cascade,user_id int references users(id),status text default 'invited',primary key(team_id,user_id));
create table if not exists challenges(id serial primary key,poster int references users(id),team_id int references teams(id),sport text,format text,starts_at timestamptz,location text,city text,level text,age_min int,age_max int,needed int default 1,kind text,note text,status text default 'open',created_at timestamptz default now());
create table if not exists responses(id serial primary key,challenge_id int references challenges(id) on delete cascade,user_id int references users(id),team_id int references teams(id),status text default 'pending',unique(challenge_id,user_id));`)
  .then(() => app.listen(process.env.PORT || 3000, () => console.log('PlaypalDk running')))
  .catch(e => { console.error('DB init failed', e); process.exit(1); });

// --- accounts
app.post('/api/signup', wrap(async (req, res) => {
  const { name, phone, password, dob, city } = req.body;
  if (!name || !phone || !city || !dob || !password || password.length < 8) return bad(res, 'Fill in all fields. Password needs 8+ characters.');
  if (isNaN(new Date(dob)) || ageOf(dob) < 15) return bad(res, 'You must be 15 or older to join.');
  if (await one('select 1 from users where phone=$1', [phone])) return bad(res, 'That phone number is already registered.', 409);
  const u = await one('insert into users(name,phone,pass,dob,city) values($1,$2,$3,$4,$5) returning id', [name.trim(), phone.trim(), hash(password), dob, city.trim()]);
  res.json({ token: token(u) });
}));
app.post('/api/login', wrap(async (req, res) => {
  const u = await one('select * from users where phone=$1', [(req.body.phone || '').trim()]);
  if (!u || !verify(req.body.password || '', u.pass)) return bad(res, 'Wrong phone number or password.', 401);
  res.json({ token: token(u) });
}));
app.get('/api/me', auth, wrap(async (req, res) => { const u = await me(req); res.json({ id: u.id, name: u.name, city: u.city, band: band(ageOf(u.dob)) }); }));

// --- friends
app.post('/api/friends', auth, wrap(async (req, res) => {
  const f = await one('select id from users where phone=$1', [(req.body.phone || '').trim()]);
  if (!f) return bad(res, 'No user with that phone number.', 404);
  if (f.id === req.uid) return bad(res, 'That is you.');
  await q('insert into friendships(a,b) select $1,$2 where not exists(select 1 from friendships where (a=$1 and b=$2) or (a=$2 and b=$1))', [req.uid, f.id]);
  res.json({ ok: true });
}));
app.get('/api/friends', auth, wrap(async (req, res) => {
  const rows = await q(`select u.id,u.name,u.city,u.dob,f.status,(f.b=$1 and f.status='pending') incoming from friendships f join users u on u.id=case when f.a=$1 then f.b else f.a end where f.a=$1 or f.b=$1`, [req.uid]);
  res.json(rows.map(({ dob, ...r }) => ({ ...r, band: band(ageOf(dob)) })));
}));
app.post('/api/friends/:id/accept', auth, wrap(async (req, res) => {
  await q(`update friendships set status='accepted' where a=$1 and b=$2`, [req.params.id, req.uid]); res.json({ ok: true });
}));

// --- teams
app.post('/api/teams', auth, wrap(async (req, res) => {
  const { name, sport, members = [] } = req.body;
  if (!name || !SPORTS.includes(sport)) return bad(res, 'Give the team a name and choose a sport.');
  const ok = await q(`select case when a=$1 then b else a end id from friendships where status='accepted' and (a=$1 or b=$1)`, [req.uid]);
  const ids = members.map(Number);
  if (ids.some(i => !ok.find(f => f.id === i))) return bad(res, 'You can only invite your friends.');
  const t = await one('insert into teams(name,sport,captain) values($1,$2,$3) returning id', [name.trim(), sport, req.uid]);
  await q(`insert into team_members(team_id,user_id,status) values($1,$2,'accepted')`, [t.id, req.uid]);
  for (const i of ids) await q('insert into team_members(team_id,user_id) values($1,$2)', [t.id, i]);
  res.json({ id: t.id });
}));
app.get('/api/teams', auth, wrap(async (req, res) => {
  const rows = await q(`select t.id,t.name,t.sport,t.captain,m.status my_status,(select json_agg(json_build_object('id',u.id,'name',u.name,'status',tm.status,'dob',u.dob)) from team_members tm join users u on u.id=tm.user_id where tm.team_id=t.id) members from teams t join team_members m on m.team_id=t.id and m.user_id=$1`, [req.uid]);
  res.json(rows.map(t => {
    const ages = t.members.filter(m => m.status === 'accepted').map(m => ageOf(m.dob));
    return { ...t, members: t.members.map(({ dob, ...m }) => m), age_min: Math.min(...ages), age_max: Math.max(...ages) };
  }));
}));
app.post('/api/teams/:id/accept', auth, wrap(async (req, res) => {
  await q(`update team_members set status='accepted' where team_id=$1 and user_id=$2`, [req.params.id, req.uid]); res.json({ ok: true });
}));
const teamAges = async id => (await q(`select u.dob from team_members m join users u on u.id=m.user_id where m.team_id=$1 and m.status='accepted'`, [id])).map(r => ageOf(r.dob));

// --- challenges
app.post('/api/challenges', auth, wrap(async (req, res) => {
  const b = req.body, u = await me(req), age = ageOf(u.dob);
  const lo = Number(b.age_min), hi = Number(b.age_max);
  if (!SPORTS.includes(b.sport) || !['individual', 'team'].includes(b.kind) || !b.starts_at || !b.location || !b.city) return bad(res, 'Fill in sport, type, time, place and area.');
  if (new Date(b.starts_at) < new Date()) return bad(res, 'Choose a time in the future.');
  if (!(lo >= 15 && hi >= lo)) return bad(res, 'Check the age range.');
  if (lo < 18 && hi >= 18) return bad(res, 'Players under 18 and adults cannot be in the same match. Keep the range 15-17 or 18+.');
  if (age < lo || age > hi) return bad(res, 'Your own age must fall inside the age range.');
  if (b.kind === 'team') {
    const t = await one('select * from teams where id=$1 and captain=$2', [b.team_id, req.uid]);
    if (!t) return bad(res, 'Choose a team you captain.');
    if ((await teamAges(t.id)).some(a => a < lo || a > hi)) return bad(res, 'Some team members are outside that age range.');
  }
  const c = await one('insert into challenges(poster,team_id,sport,format,starts_at,location,city,level,age_min,age_max,needed,kind,note) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) returning id',
    [req.uid, b.kind === 'team' ? b.team_id : null, b.sport, b.format || null, b.starts_at, b.location, b.city, LEVELS.includes(b.level) ? b.level : null, lo, hi, Math.max(1, Number(b.needed) || 1), b.kind, b.note || null]);
  res.json({ id: c.id });
}));
app.get('/api/challenges', auth, wrap(async (req, res) => {
  const age = ageOf((await me(req)).dob), p = [req.uid, age], w = [];
  if (SPORTS.includes(req.query.sport)) { p.push(req.query.sport); w.push(`and c.sport=$${p.length}`); }
  if (req.query.city) { p.push('%' + req.query.city + '%'); w.push(`and c.city ilike $${p.length}`); }
  res.json(await q(`select c.id,c.sport,c.format,c.kind,c.starts_at,c.location,c.city,c.level,c.age_min,c.age_max,c.needed,c.note,u.name poster_name,t.name team_name,r.status my_status from challenges c join users u on u.id=c.poster left join teams t on t.id=c.team_id left join responses r on r.challenge_id=c.id and r.user_id=$1 where c.status='open' and c.starts_at>now() and c.poster<>$1 and $2 between c.age_min and c.age_max ${w.join(' ')} order by c.starts_at limit 100`, p));
}));
app.post('/api/challenges/:id/respond', auth, wrap(async (req, res) => {
  const c = await one(`select * from challenges where id=$1 and status='open' and starts_at>now()`, [req.params.id]);
  if (!c) return bad(res, 'This challenge is no longer open.', 404);
  const age = ageOf((await me(req)).dob);
  if (age < c.age_min || age > c.age_max) return bad(res, 'You are outside this challenge’s age range.', 403);
  let teamId = null;
  if (c.kind === 'team') {
    const t = await one('select * from teams where id=$1 and captain=$2 and sport=$3', [req.body.team_id, req.uid, c.sport]);
    if (!t) return bad(res, 'Choose a team you captain for this sport.');
    if ((await teamAges(t.id)).some(a => a < c.age_min || a > c.age_max)) return bad(res, 'Some of your team are outside the age range.', 403);
    teamId = t.id;
  }
  const r = await q('insert into responses(challenge_id,user_id,team_id) values($1,$2,$3) on conflict do nothing returning id', [c.id, req.uid, teamId]);
  if (!r.length) return bad(res, 'You already responded.', 409);
  res.json({ ok: true });
}));
app.get('/api/mine', auth, wrap(async (req, res) => {
  const posted = await q(`select c.id,c.sport,c.kind,c.starts_at,c.location,c.status,c.needed,coalesce(json_agg(json_build_object('id',r.id,'name',u.name,'status',r.status)) filter (where r.id is not null),'[]') responses from challenges c left join responses r on r.challenge_id=c.id left join users u on u.id=r.user_id where c.poster=$1 group by c.id order by c.starts_at`, [req.uid]);
  const responded = await q('select c.id,c.sport,c.starts_at,c.location,r.status from responses r join challenges c on c.id=r.challenge_id where r.user_id=$1 order by c.starts_at', [req.uid]);
  res.json({ posted, responded });
}));
app.post('/api/responses/:id/decide', auth, wrap(async (req, res) => {
  const r = await one('select r.id,r.challenge_id,c.kind,c.needed from responses r join challenges c on c.id=r.challenge_id where r.id=$1 and c.poster=$2', [req.params.id, req.uid]);
  if (!r) return bad(res, 'Not found.', 404);
  await q('update responses set status=$1 where id=$2', [req.body.approve ? 'approved' : 'declined', r.id]);
  const n = (await one(`select count(*)::int n from responses where challenge_id=$1 and status='approved'`, [r.challenge_id])).n;
  if (r.kind === 'team' ? n >= 1 : n >= r.needed) await q(`update challenges set status='matched' where id=$1`, [r.challenge_id]);
  res.json({ ok: true });
}));
app.post('/api/challenges/:id/cancel', auth, wrap(async (req, res) => {
  await q(`update challenges set status='cancelled' where id=$1 and poster=$2`, [req.params.id, req.uid]); res.json({ ok: true });
}));
