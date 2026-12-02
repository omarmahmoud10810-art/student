'use strict'
// Minimal .env loader (no extra dependency): KEY=value lines; empty values are ignored
try { require('fs').readFileSync(require('path').join(__dirname, '.env'), 'utf8').split(/\r?\n/).forEach((l) => { const m = l.match(/^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$/); if (m && m[2] !== '' && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '') }) } catch {}
const express = require('express'), helmet = require('helmet'), cors = require('cors'), rateLimit = require('express-rate-limit')
const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), { Pool } = require('pg'), crypto = require('crypto'), path = require('path')

const cleanName = (s) => String(s ?? '').normalize('NFKC').trim().replace(/\s+/g, ' ')
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex')

function validateCreds(username, password) {
  const e = {}, n = cleanName(username)
  if (!n) e.username = 'اكتب الاسم'
  else if (n.length < 2) e.username = 'الاسم قصير جدًا (حرفان على الأقل)'
  else if (n.length > 40) e.username = 'الاسم طويل جدًا (40 حرفًا كحد أقصى)'
  if (typeof password !== 'string' || !password) e.password = 'اكتب كلمة المرور'
  else if (password.length < 8) e.password = 'كلمة المرور 8 أحرف على الأقل'
  else if (Buffer.byteLength(password) > 72) e.password = 'كلمة المرور طويلة جدًا'
  return e
}

function validateSession(b) {
  const s = { name: cleanName(b?.name), date: String(b?.date ?? ''), time: String(b?.time ?? ''), subj: cleanName(b?.subj), dur: Number(b?.dur) }
  const okDate = /^\d{4}-\d{2}-\d{2}$/.test(s.date) && !isNaN(new Date(s.date + 'T00:00:00Z'))
  if (!s.name || s.name.length > 60 || !okDate || !/^([01]\d|2[0-3]):[0-5]\d$/.test(s.time) || !s.subj || s.subj.length > 60 || !Number.isInteger(s.dur) || s.dur < 5 || s.dur > 1440) return null
  return s
}
const dupMsg = (name) => `⚠️ Error: الحصة مكررة — يوجد حصة للطالب «${name}» بنفس التاريخ والوقت`
const isUnique = (e) => e && e.code === '23505'

function createApp({ databaseUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL, secret = process.env.JWT_SECRET, pool } = {}) {
  if (!secret) {
    if (process.env.NODE_ENV === 'production') throw new Error('JWT_SECRET is required in production')
    secret = 'dev-only-secret-change-me'; console.warn('WARNING: JWT_SECRET not set (dev secret in use)')
  }
  if (!pool) {
    if (!databaseUrl) throw new Error('DATABASE_URL is required (Postgres connection string)')
    pool = new Pool({ connectionString: databaseUrl, max: 3, idleTimeoutMillis: 10000 })
  }
  const q1 = async (sql, p) => (await pool.query(sql, p)).rows[0]
  const qa = async (sql, p) => (await pool.query(sql, p)).rows
  const qn = async (sql, p) => (await pool.query(sql, p)).rowCount
  // Create tables once per cold start (idempotent)
  let ready
  const init = () => ready || (ready = pool.query(`
    CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, username TEXT NOT NULL, username_norm TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, name_norm TEXT NOT NULL,
      lesson_date TEXT NOT NULL, lesson_time TEXT NOT NULL, subj TEXT NOT NULL, dur INTEGER NOT NULL, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE(user_id, name_norm, lesson_date, lesson_time));
    CREATE TABLE IF NOT EXISTS refresh_tokens(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL);`).catch((e) => { ready = null; throw e }))
  let dummy
  const getDummy = () => dummy || (dummy = bcrypt.hash('dummy-password', 12))

  const app = express()
  if (process.env.TRUST_PROXY === '1' || process.env.VERCEL) app.set('trust proxy', 1)
  app.use((q, r, n) => init().then(() => n(), n))
  const origins = (process.env.CORS_ORIGIN || '').split(',').map((s) => s.trim()).filter(Boolean)
  app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", 'data:', 'blob:'], connectSrc: ["'self'", ...origins], objectSrc: ["'none'"], frameAncestors: ["'none'"] } } }))
  if (origins.length) app.use('/api', cors({ origin: origins }))
  app.use(express.json({ limit: '2mb' }))
  const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: Number(process.env.AUTH_RATE_LIMIT || 30), standardHeaders: true, legacyHeaders: false, message: { error: 'محاولات كثيرة، حاول بعد قليل' } })
  const wrap = (f) => (q, r, n) => Promise.resolve(f(q, r, n)).catch((e) => { console.error(e); r.status(500).json({ error: 'خطأ في السيرفر' }) })

  async function issue(user) {
    const token = jwt.sign({ sub: String(user.id) }, secret, { expiresIn: '15m' })
    const refreshToken = crypto.randomBytes(48).toString('base64url')
    await pool.query('INSERT INTO refresh_tokens(hash,user_id,expires_at) VALUES($1,$2,$3)', [sha(refreshToken), user.id, Date.now() + 7 * 864e5])
    await pool.query('DELETE FROM refresh_tokens WHERE expires_at < $1', [Date.now()])
    return { token, refreshToken, user: { id: user.id, username: user.username } }
  }
  const auth = (q, r, n) => {
    try { q.uid = Number(jwt.verify((q.headers.authorization || '').replace(/^Bearer /, ''), secret).sub); n() }
    catch { r.status(401).json({ error: 'انتهت الجلسة، سجّل الدخول من جديد' }) }
  }

  app.post('/api/signup', authLimiter, wrap(async (q, r) => {
    const { username, password } = q.body || {}, errors = validateCreds(username, password)
    if (errors.username || errors.password) return r.status(400).json({ error: 'بيانات غير صحيحة', errors })
    const name = cleanName(username), taken = { error: 'هذا الاسم مسجّل بالفعل', errors: { username: 'هذا الاسم مسجّل بالفعل، سجّل الدخول بدل إنشاء حساب' } }
    if (await q1('SELECT 1 FROM users WHERE username_norm=$1', [name.toLowerCase()])) return r.status(409).json(taken)
    const hash = await bcrypt.hash(password, 12)
    try {
      const row = await q1('INSERT INTO users(username,username_norm,password_hash) VALUES($1,$2,$3) RETURNING id', [name, name.toLowerCase(), hash])
      r.status(201).json({ message: 'تم إنشاء الحساب', ...(await issue({ id: row.id, username: name })) })
    } catch (e) { if (isUnique(e)) return r.status(409).json(taken); throw e }
  }))
  app.post('/api/login', authLimiter, wrap(async (q, r) => {
    const { username, password } = q.body || {}
    const u = await q1('SELECT * FROM users WHERE username_norm=$1', [cleanName(username).toLowerCase()])
    const ok = await bcrypt.compare(typeof password === 'string' ? password : '', u ? u.password_hash : await getDummy())
    if (!u || !ok) return r.status(401).json({ error: 'الاسم أو كلمة المرور غير صحيحة' })
    r.json({ message: 'تم تسجيل الدخول', ...(await issue(u)) })
  }))
  app.post('/api/refresh', authLimiter, wrap(async (q, r) => {
    const h = sha(String(q.body?.refreshToken || '')), row = await q1('SELECT * FROM refresh_tokens WHERE hash=$1', [h])
    if (!row || Number(row.expires_at) < Date.now()) { if (row) await pool.query('DELETE FROM refresh_tokens WHERE hash=$1', [h]); return r.status(401).json({ error: 'انتهت الجلسة' }) }
    // atomic rotate: only one concurrent request can consume a given refresh token
    if (!(await qn('DELETE FROM refresh_tokens WHERE hash=$1', [h]))) return r.status(401).json({ error: 'انتهت الجلسة' })
    const u = await q1('SELECT id,username FROM users WHERE id=$1', [row.user_id])
    if (!u) return r.status(401).json({ error: 'انتهت الجلسة' })
    r.json(await issue(u))
  }))
  app.post('/api/logout', wrap(async (q, r) => { await pool.query('DELETE FROM refresh_tokens WHERE hash=$1', [sha(String(q.body?.refreshToken || ''))]); r.json({ ok: true }) }))
  app.get('/api/me', auth, wrap(async (q, r) => { const u = await q1('SELECT id,username FROM users WHERE id=$1', [q.uid]); u ? r.json({ user: u }) : r.status(401).json({ error: 'غير موجود' }) }))

  const COLS = 'id,name,lesson_date AS date,lesson_time AS time,subj,dur'
  app.get('/api/sessions', auth, wrap(async (q, r) => r.json({ sessions: await qa(`SELECT ${COLS} FROM sessions WHERE user_id=$1 ORDER BY lesson_date,lesson_time`, [q.uid]) })))
  app.post('/api/sessions', auth, wrap(async (q, r) => {
    const s = validateSession(q.body); if (!s) return r.status(400).json({ error: 'بيانات الحصة غير صحيحة' })
    const id = crypto.randomUUID()
    try { await pool.query('INSERT INTO sessions(id,user_id,name,name_norm,lesson_date,lesson_time,subj,dur) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [id, q.uid, s.name, s.name.toLowerCase(), s.date, s.time, s.subj, s.dur]) }
    catch (e) { if (isUnique(e)) return r.status(409).json({ error: dupMsg(s.name) }); throw e }
    r.status(201).json({ session: { id, ...s } })
  }))
  app.put('/api/sessions/:id', auth, wrap(async (q, r) => {
    const s = validateSession(q.body); if (!s) return r.status(400).json({ error: 'بيانات الحصة غير صحيحة' })
    try {
      const n = await qn('UPDATE sessions SET name=$1,name_norm=$2,lesson_date=$3,lesson_time=$4,subj=$5,dur=$6 WHERE id=$7 AND user_id=$8', [s.name, s.name.toLowerCase(), s.date, s.time, s.subj, s.dur, q.params.id, q.uid])
      if (!n) return r.status(404).json({ error: 'الحصة غير موجودة' })
    } catch (e) { if (isUnique(e)) return r.status(409).json({ error: dupMsg(s.name) }); throw e }
    r.json({ session: { id: q.params.id, ...s } })
  }))
  app.delete('/api/sessions/:id', auth, wrap(async (q, r) => r.json({ deleted: await qn('DELETE FROM sessions WHERE id=$1 AND user_id=$2', [q.params.id, q.uid]) })))
  app.delete('/api/sessions', auth, wrap(async (q, r) => {
    const name = cleanName(q.query.name).toLowerCase(); if (!name) return r.status(400).json({ error: 'حدد اسم الطالب' })
    r.json({ deleted: await qn('DELETE FROM sessions WHERE user_id=$1 AND name_norm=$2', [q.uid, name]) })
  }))
  app.post('/api/sessions/import', auth, wrap(async (q, r) => {
    const items = Array.isArray(q.body?.items) ? q.body.items.slice(0, 5000) : null
    if (!items) return r.status(400).json({ error: 'ملف النسخة غير صالح' })
    let added = 0, skipped = 0
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      for (const x of items) {
        const s = validateSession(x); if (!s) { skipped++; continue }
        const res = await client.query('INSERT INTO sessions(id,user_id,name,name_norm,lesson_date,lesson_time,subj,dur) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING', [crypto.randomUUID(), q.uid, s.name, s.name.toLowerCase(), s.date, s.time, s.subj, s.dur])
        res.rowCount ? added++ : skipped++
      }
      await client.query('COMMIT')
    } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e } finally { client.release() }
    r.json({ added, skipped })
  }))

  app.use('/api', (q, r) => r.status(404).json({ error: 'غير موجود' }))
  app.use(express.static(path.join(__dirname, 'public')))
  // error handler (e.g. DB down during init) -> JSON, never a stack trace
  app.use((e, q, r, n) => { console.error(e); if (r.headersSent) return n(e); r.status(e.type === 'entity.parse.failed' ? 400 : 500).json({ error: e.type === 'entity.parse.failed' ? 'بيانات غير صالحة' : 'خطأ في السيرفر' }) })
  app.close = () => pool.end()
  return app
}

module.exports = { createApp }
if (require.main === module) {
  const port = process.env.PORT || 3000
  createApp().listen(port, () => console.log('Running on http://localhost:' + port))
}
