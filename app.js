/* ============================================================================
   Innoverse 2027 Manager — app.js
   Single-file app logic.
   ----------------------------------------------------------------------------
   DATA LAYER — FIRESTORE (source of truth) + localStorage (offline cache)
   Every read/write of app data goes through loadDB() / saveDB() below.
   saveDB() always writes the localStorage cache immediately (so the app
   works offline), and — once the user has logged in and Firebase sync is
   running — also pushes the data to Firestore (see firebase.js,
   window.FirebaseSync). A live onSnapshot listener brings in changes made
   on other devices through applyRemoteData(). Until Anonymous sign-in is
   enabled and firestore.rules are published in the Firebase console, sync
   stays off and the app works on localStorage only — see README.md.
   ----------------------------------------------------------------------------
   NOTE ON LOGIN / SECURITY (updated by security audit, 9 Dec 2026):
   - The admin password is NEVER stored in plaintext. On first run there is
     no admin password at all: the admin must set one on the login page
     (first-run setup), and it is stored only as a salted SHA-256 hash
     (see hashPassword / verifyPassword). No demo credentials are shown
     anywhere in the app or docs.
   - Volunteers log in with their name + the phone number the admin saved
     for them. There is NO fallback password: if no phone is saved, the
     volunteer cannot log in until the admin adds one.
   - All data coming from localStorage or Firestore passes through
     sanitizeDB() before use: ids must match a safe charset (they are
     interpolated into onclick handlers, so anything else is regenerated),
     enums and score ranges are enforced, and strings are length-capped.
     This is what stops a malicious shared document from injecting an
     admin account or script code into another device's page.
   - Admin-only actions re-check isAdmin() inside the handler itself —
     hiding a button is not a security boundary.
   - Firebase web apiKeys are public client config by design (Google's
     own docs); the real protection is firestore.rules + auth, not the key.
   ============================================================================ */
'use strict';

const DB_KEY = 'innoverse2027_db_v1';
const SESSION_KEY = 'innoverse2027_session';
const EVENT_DATE = new Date('2027-01-22T09:00:00+05:30');

/* ------------------------- Seed data ------------------------------------ */
const WORK_AREAS = [
  { name: 'Tech Management', size: '4 volunteers + 1 leader', note: 'Technical team' },
  { name: 'Logistics / Arrangement', size: '8 volunteers + 1 leader', note: '' },
  { name: 'Hospitality + Photography', size: '10 volunteers + 1 leader', note: '' },
  { name: 'Content Design', size: 'Idea Generation 5, Implementation 4, Broadcasting 4', note: '' },
  { name: 'Social Media', size: '8 volunteers + 1 leader', note: '' },
  { name: 'Alumni Communication', size: '8 volunteers + 1 leader', note: '' },
  { name: 'Hostel & Mess Management', size: '40 volunteers (1 per team) + 1 leader', note: 'Leader reports to the Faculty Coordinator' },
  { name: 'Documentation', size: 'TBD', note: '' },
  { name: 'Marketing', size: 'TBD', note: '' },
  { name: 'Registration & Selection', size: 'TBD', note: '' },
  { name: 'Judging & Mentors (Score Sheet)', size: 'TBD', note: '' }
];

const DEFAULT_TASKS = [
  ['Tech Management', 'Landing page', ''],
  ['Social Media', 'Social media promotion', ''],
  ['Registration & Selection', 'College email communication system', ''],
  ['Content Design', 'Poster design', ''],
  ['Logistics / Arrangement', 'Table decoration / design', ''],
  ['Registration & Selection', 'Registration & selection (online + offline)', ''],
  ['Hospitality + Photography', 'Hospitality', ''],
  ['Judging & Mentors (Score Sheet)', 'Score sheet preparation', ''],
  ['Judging & Mentors (Score Sheet)', 'Judge coordination', ''],
  ['Content Design', 'Problem statement preparation', '']
];

function uid() {
  return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

/* ------------------------- Password hashing ----------------------------- */
/* Synchronous SHA-256 (hex). Used to store the admin password as a salted
   hash instead of plaintext. Verified against the standard test vectors
   (see the test harness): sha256('') and sha256('abc'). */
function sha256Hex(input) {
  var ascii = unescape(encodeURIComponent(input));
  function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
  var maxWord = Math.pow(2, 32), i, j, result = '';
  var words = [], bitLength = ascii.length * 8;
  var hash = sha256Hex.h = sha256Hex.h || [], k = sha256Hex.k = sha256Hex.k || [];
  var primeCounter = k.length, isComposite = {};
  for (var candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
      hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  ascii += '\x80';
  while (ascii.length % 64 - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    if (j >> 8) return '';
    words[i >> 2] |= j << ((3 - i) % 4) * 8;
  }
  words[words.length] = ((bitLength / maxWord) | 0);
  words[words.length] = (bitLength);
  for (j = 0; j < words.length;) {
    var w = words.slice(j, j += 16), oldHash = hash;
    hash = hash.slice(0, 8);
    for (i = 0; i < 64; i++) {
      var w15 = w[i - 15], w2 = w[i - 2];
      var a = hash[0], e = hash[4];
      var temp1 = hash[7]
        + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25))
        + ((e & hash[5]) ^ ((~e) & hash[6]))
        + k[i]
        + (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
      var temp2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash = [(temp1 + temp2) | 0].concat(hash);
      hash[4] = (hash[4] + temp1) | 0;
    }
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }
  for (i = 0; i < 8; i++) {
    for (j = 3; j + 1; j--) {
      var b = (hash[i] >> (j * 8)) & 255;
      result += ((b < 16) ? 0 : '') + b.toString(16);
    }
  }
  return result;
}
function makeSalt() {
  var bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(bytes);
  else for (var i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  var s = '';
  for (var i = 0; i < bytes.length; i++) s += ('0' + bytes[i].toString(16)).slice(-2);
  return s;
}
function hashPassword(password, salt) {
  return sha256Hex(salt + '::innoverse2027::' + password);
}
/* Length-checked compare (no early exit on first mismatch). */
function verifyPassword(password, user) {
  if (!user || !user.passwordHash || !user.salt) return false;
  var expected = user.passwordHash, actual = hashPassword(password, user.salt);
  if (typeof expected !== 'string' || expected.length !== actual.length) return false;
  var diff = 0;
  for (var i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
  return diff === 0;
}

/* ------------------------- Input limits & sanitising -------------------- */
/* Strings are capped so one huge value cannot blow up localStorage or the
   1 MB Firestore document. Ids are interpolated into inline onclick
   handlers, so they must match a strict charset — anything else is
   regenerated, never rendered. */
const MAXLEN = { name: 120, phone: 30, work: 300, task: 200, assignee: 120, title: 200, desc: 1000, college: 150, members: 300, contact: 120, size: 200, note: 200 };
const MAXCOUNT = { volunteers: 500, tasks: 1000, pteams: 100, problems: 20, judges: 50, workAreas: 50 };
const STATUSES = ['Not started', 'In progress', 'Done'];
const VOL_ROLES = ['Leader', 'Volunteer'];
const TRACKS = ['AgriTech', 'HealthTech'];
const PAYMENTS = ['Paid', 'Pending'];
const SCREENINGS = ['Selected', 'Waitlist'];
const JUDGE_ROLES = ['Alumni Judge', 'Main Judge (Final)'];
const PRES_MAX = { innovation: 25, technical: 25, impact: 20, feasibility: 15, presentation: 15 };

function clampStr(v, max, fallback) {
  var s = String(v == null ? '' : v);
  if (s.length > max) s = s.slice(0, max);
  return s === '' && fallback !== undefined ? fallback : s;
}
function isSafeId(v) {
  return typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(v);
}
function cleanEnum(v, allowed, fallback) {
  return allowed.indexOf(v) !== -1 ? v : fallback;
}
function cleanDate(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return '';
  var d = new Date(v + 'T00:00:00Z');
  if (isNaN(d.getTime())) return '';
  var parts = v.split('-').map(Number);
  if (d.getUTCFullYear() !== parts[0] || d.getUTCMonth() + 1 !== parts[1] || d.getUTCDate() !== parts[2]) return '';
  return v;
}
function cleanScore(v, max) {
  var n = Number(v);
  if (typeof v === 'boolean' || v === '' || v === null || v === undefined || isNaN(n) || !isFinite(n)) return undefined;
  if (n < 0 || n > max) return undefined;
  return Math.round(n * 100) / 100;
}

/* Deep-validate + clean a whole DB object (from localStorage or Firestore).
   Returns a clean DB, or null if the top-level shape is wrong. Anything
   suspicious is dropped or coerced — never rendered raw. In particular:
   - only the single 'admin' Admin account survives (a remote document
     cannot inject extra admin accounts);
   - any legacy plaintext `password` field is dropped;
   - ids that are not a safe charset are regenerated (they go into onclick
     handlers, where escaping does NOT protect). */
function sanitizeDB(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d) || d.version !== 1) return null;
  if (!Array.isArray(d.users) || !Array.isArray(d.volunteers) || !Array.isArray(d.tasks) ||
      !Array.isArray(d.workAreas) || !Array.isArray(d.pteams) || !Array.isArray(d.problems) ||
      !Array.isArray(d.judges) || !d.aptitude || typeof d.aptitude !== 'object' || Array.isArray(d.aptitude) ||
      !d.presentation || typeof d.presentation !== 'object' || Array.isArray(d.presentation)) return null;
  var out = { version: 1, users: [], workAreas: [], volunteers: [], tasks: [], pteams: [], problems: [], judges: [], aptitude: {}, presentation: {} };
  var adminUser = d.users.filter(function (u) { return u && typeof u === 'object'; })
    .find(function (u) { return typeof u.username === 'string' && u.username.toLowerCase() === 'admin' && u.role === 'Admin'; });
  out.users = [{
    username: 'admin', role: 'Admin', display: 'Admin',
    passwordHash: (adminUser && typeof adminUser.passwordHash === 'string' && /^[0-9a-f]{64}$/.test(adminUser.passwordHash)) ? adminUser.passwordHash : null,
    salt: (adminUser && typeof adminUser.salt === 'string' && /^[0-9a-f]{32}$/.test(adminUser.salt)) ? adminUser.salt : null
  }];
  out.workAreas = d.workAreas.slice(0, MAXCOUNT.workAreas).filter(function (w) { return w && typeof w === 'object'; }).map(function (w) {
    return {
      id: isSafeId(w.id) ? w.id : uid(),
      name: clampStr(w.name, MAXLEN.name, 'Unnamed area'),
      size: clampStr(w.size, MAXLEN.size),
      note: clampStr(w.note, MAXLEN.note),
      faculty: clampStr(w.faculty, MAXLEN.name, 'TBD'),
      leader: clampStr(w.leader, MAXLEN.name, 'TBD')
    };
  });
  out.volunteers = d.volunteers.slice(0, MAXCOUNT.volunteers).filter(function (v) { return v && typeof v === 'object'; }).map(function (v) {
    return {
      id: isSafeId(v.id) ? v.id : uid(),
      name: clampStr(v.name, MAXLEN.name, 'TBD'),
      phone: clampStr(v.phone, MAXLEN.phone),
      team: clampStr(v.team, MAXLEN.name),
      role: cleanEnum(v.role, VOL_ROLES, 'Volunteer'),
      work: clampStr(v.work, MAXLEN.work),
      status: cleanEnum(v.status, STATUSES, 'Not started')
    };
  });
  out.tasks = d.tasks.slice(0, MAXCOUNT.tasks).filter(function (t) { return t && typeof t === 'object'; }).map(function (t) {
    return {
      id: isSafeId(t.id) ? t.id : uid(),
      team: clampStr(t.team, MAXLEN.name),
      name: clampStr(t.name, MAXLEN.task, 'Untitled task'),
      assignee: clampStr(t.assignee, MAXLEN.assignee),
      deadline: cleanDate(t.deadline),
      status: cleanEnum(t.status, STATUSES, 'Not started')
    };
  });
  var seenSlots = {};
  out.pteams = d.pteams.slice(0, MAXCOUNT.pteams).filter(function (t) { return t && typeof t === 'object'; }).map(function (t) {
    var slot = Number(t.slot);
    if (!isFinite(slot) || Math.floor(slot) !== slot || slot < 1 || slot > 40) return null;
    if (seenSlots[slot]) return null;
    seenSlots[slot] = true;
    var problem = Number(t.problem);
    if (!isFinite(problem) || Math.floor(problem) !== problem || problem < 1 || problem > 5) problem = ((slot - 1) % 5) + 1;
    return {
      id: isSafeId(t.id) ? t.id : uid(),
      slot: slot,
      name: clampStr(t.name, MAXLEN.name, 'Team ' + slot + ' — TBD'),
      college: clampStr(t.college, MAXLEN.college, 'TBD'),
      track: cleanEnum(t.track, TRACKS, slot <= 20 ? 'AgriTech' : 'HealthTech'),
      problem: problem,
      members: clampStr(t.members, MAXLEN.members),
      contact: clampStr(t.contact, MAXLEN.contact),
      payment: cleanEnum(t.payment, PAYMENTS, 'Pending'),
      screening: cleanEnum(t.screening, SCREENINGS, 'Waitlist')
    };
  }).filter(function (t) { return t !== null; });
  out.problems = d.problems.slice(0, MAXCOUNT.problems).filter(function (p) { return p && typeof p === 'object'; }).map(function (p) {
    var num = Number(p.num);
    if (!isFinite(num) || Math.floor(num) !== num || num < 1 || num > 5) num = 1;
    return {
      id: isSafeId(p.id) ? p.id : uid(),
      track: cleanEnum(p.track, TRACKS, 'AgriTech'),
      num: num,
      title: clampStr(p.title, MAXLEN.title, 'Problem Statement — TBD'),
      description: clampStr(p.description, MAXLEN.desc)
    };
  });
  out.judges = d.judges.slice(0, MAXCOUNT.judges).filter(function (j) { return j && typeof j === 'object'; }).map(function (j) {
    return {
      id: isSafeId(j.id) ? j.id : uid(),
      name: clampStr(j.name, MAXLEN.name, 'Judge — TBD'),
      role: cleanEnum(j.role, JUDGE_ROLES, 'Alumni Judge')
    };
  });
  Object.keys(d.aptitude).forEach(function (k) {
    var slot = Number(k);
    if (!isFinite(slot) || Math.floor(slot) !== slot || slot < 1 || slot > 40) return;
    var n = cleanScore(d.aptitude[k], 50);
    if (n !== undefined) out.aptitude[slot] = n;
  });
  Object.keys(d.presentation).forEach(function (k) {
    var slot = Number(k);
    if (!isFinite(slot) || Math.floor(slot) !== slot || slot < 1 || slot > 40) return;
    var s = d.presentation[k];
    if (!s || typeof s !== 'object' || Array.isArray(s)) return;
    var clean = {};
    Object.keys(PRES_MAX).forEach(function (crit) {
      var n = cleanScore(s[crit], PRES_MAX[crit]);
      if (n !== undefined) clean[crit] = n;
    });
    out.presentation[slot] = clean;
  });
  return out;
}

function seedDB() {
  const workAreas = WORK_AREAS.map((w) => ({
    id: uid(), name: w.name, size: w.size, note: w.note,
    faculty: 'TBD', leader: 'TBD'
  }));
  const volunteers = workAreas.map((w) => ({
    id: uid(), name: 'TBD — Leader (' + w.name + ')', phone: '',
    team: w.name, role: 'Leader', work: 'Team leader — TBD', status: 'Not started'
  }));
  const tasks = DEFAULT_TASKS.map(([team, name]) => ({
    id: uid(), team, name, assignee: '', deadline: '', status: 'Not started'
  }));
  const pteams = [];
  for (let n = 1; n <= 40; n++) {
    pteams.push({
      id: uid(), slot: n, name: 'Team ' + n + ' — TBD', college: 'TBD',
      track: n <= 20 ? 'AgriTech' : 'HealthTech',
      problem: ((n - 1) % 5) + 1, members: '', contact: '',
      payment: 'Pending', screening: 'Waitlist'
    });
  }
  const problems = [];
  ['AgriTech', 'HealthTech'].forEach((track) => {
    for (let k = 1; k <= 5; k++) {
      problems.push({
        id: uid(), track, num: k,
        title: 'Problem Statement ' + k + ' — TBD',
        description: 'TBD — to be finalised by the faculty. Revealed to teams on the event day.'
      });
    }
  });
  const judges = [];
  for (let i = 1; i <= 10; i++) judges.push({ id: uid(), name: 'Alumni Judge ' + i, role: 'Alumni Judge' });
  for (let i = 1; i <= 3; i++) judges.push({ id: uid(), name: 'Main Judge ' + i, role: 'Main Judge (Final)' });
  return {
    version: 1,
    /* No admin password exists on first run (passwordHash null). The admin
       sets one on the login page (first-run setup); it is stored only as a
       salted SHA-256 hash. Never put a real password here. */
    users: [{ username: 'admin', passwordHash: null, salt: null, role: 'Admin', display: 'Admin' }],
    workAreas, volunteers, tasks, pteams, problems, judges,
    aptitude: {},       // team slot number -> score out of 50
    presentation: {}    // team slot number -> { innovation, technical, impact, feasibility, presentation }
  };
}

/* ------------------------- DATA LAYER ----------------------------------- */
function loadDB() {
  try {
    const raw = localStorage.getItem(DB_KEY);
    if (!raw) {
      const db = seedDB();
      localStorage.setItem(DB_KEY, JSON.stringify(db));
      return db;
    }
    const clean = sanitizeDB(JSON.parse(raw));
    if (!clean) throw new Error('Stored data failed validation');
    return clean;
  } catch (e) {
    console.error('Could not load data, re-seeding.', e);
    const db = seedDB();
    localStorage.setItem(DB_KEY, JSON.stringify(db));
    return db;
  }
}
function saveDB() {
  localStorage.setItem(DB_KEY, JSON.stringify(db));
  // Firestore push (debounced inside firebase.js). Only once sync is running.
  if (firebaseSynced && typeof window !== 'undefined' && window.FirebaseSync) {
    try { window.FirebaseSync.push(db); }
    catch (e) { console.warn('Firebase push failed — data is still saved locally.', e); }
  }
}
let db = loadDB();

/* ------------------------- Firebase sync -------------------------------- */
/* Firestore is the source of truth once the user logs in; localStorage is
   the offline cache. See firebase.js (window.FirebaseSync). Until Anonymous
   sign-in is enabled and firestore.rules are published in the Firebase
   console, sync stays off and the app works on localStorage only. */
let firebaseSynced = false;
let lastSyncedJson = '';
let pendingRemoteRender = false;

function setSyncStatus(text, cls) {
  const el = (typeof document !== 'undefined') ? document.getElementById('syncStatus') : null;
  if (el) { el.textContent = text; el.className = 'sync-status ' + (cls || 'off'); }
}

/* Only accept remote data that has the exact DB shape we expect. */
function isValidRemoteData(d) {
  return d && typeof d === 'object' && d.version === 1 &&
    Array.isArray(d.users) && Array.isArray(d.volunteers) && Array.isArray(d.tasks) &&
    Array.isArray(d.workAreas) && Array.isArray(d.pteams) && Array.isArray(d.problems) &&
    Array.isArray(d.judges) &&
    d.aptitude && typeof d.aptitude === 'object' &&
    d.presentation && typeof d.presentation === 'object';
}

/* Apply a newer copy of the shared data that arrived from Firestore.
   The remote document is untrusted input (any anonymous user can write
   it), so it is deep-sanitised first — see sanitizeDB(). */
function applyRemoteData(data) {
  if (!isValidRemoteData(data)) {
    console.warn('Ignoring remote data with an unexpected shape.');
    return;
  }
  const clean = sanitizeDB(data);
  if (!clean) {
    console.warn('Ignoring remote data that failed validation.');
    return;
  }
  const json = JSON.stringify(clean);
  if (json === lastSyncedJson) return; // nothing new
  lastSyncedJson = json;
  db = clean;
  try { localStorage.setItem(DB_KEY, json); } catch (e) { /* cache write failed */ }
  // Don't yank the UI out from under a user who is typing in a form — wait
  // until they leave the field, then re-render.
  const active = (typeof document !== 'undefined' && document.activeElement) || null;
  const tag = active && active.tagName ? active.tagName : '';
  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
    pendingRemoteRender = true;
    return;
  }
  renderAll();
}

/* Sign in anonymously and start the live Firestore listener. Called after
   the app's own local login succeeds (and again on reload if a session
   already exists). Safe to call repeatedly — it runs only once. */
async function ensureFirebaseSync() {
  if (firebaseSynced) return true;
  const fb = (typeof window !== 'undefined' && window.FirebaseSync) || null;
  if (!fb) { setSyncStatus('Sync: local only', 'off'); return false; }
  try {
    setSyncStatus('Sync: connecting…', 'connecting');
    await fb.signIn();
    fb.onStatus((s) => {
      if (s === 'live') setSyncStatus('Sync: live', 'live');
      else if (s === 'error') setSyncStatus('Sync: unavailable', 'error');
      else if (s === 'connecting') setSyncStatus('Sync: connecting…', 'connecting');
    });
    await fb.startSync({
      getLocal: () => db,
      onRemote: applyRemoteData
    });
    firebaseSynced = true;
    lastSyncedJson = JSON.stringify(db);
    setSyncStatus('Sync: live', 'live');
    return true;
  } catch (e) {
    console.warn('Firebase sync unavailable — using local data only.', e);
    setSyncStatus('Sync: unavailable', 'error');
    return false;
  }
}

/* ------------------------- Auth ----------------------------------------- */
function getSession() {
  try { return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); }
  catch (e) { return null; }
}
function setSession(s) {
  if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
  else sessionStorage.removeItem(SESSION_KEY);
}
function currentUser() { return getSession(); }
function isAdmin() { const u = currentUser(); return !!(u && u.role === 'Admin'); }

function adminPasswordIsSet() {
  const a = db.users.find((u) => u.username === 'admin');
  return !!(a && a.passwordHash && a.salt);
}
/* First-run setup: create the admin password (salted SHA-256 hash).
   Only possible while no admin password exists yet. */
function setupAdminPassword(pw1, pw2) {
  if (adminPasswordIsSet()) return { ok: false, error: 'Admin password is already set. Log in to change it.' };
  if (!pw1 || pw1.length < 8) return { ok: false, error: 'Password must be at least 8 characters.' };
  if (pw1 !== pw2) return { ok: false, error: 'Passwords do not match.' };
  const admin = db.users.find((u) => u.username === 'admin');
  if (!admin) return { ok: false, error: 'Admin account is missing. Reset the app data and try again.' };
  admin.salt = makeSalt();
  admin.passwordHash = hashPassword(pw1, admin.salt);
  saveDB();
  return { ok: true };
}

/* Login brute-force guard: 5 wrong attempts locks logins for 60 seconds. */
const LOGIN_MAX_ATTEMPTS = 5, LOGIN_LOCK_MS = 60000;
let loginFail = { count: 0, until: 0 };
function loginLocked() { return Date.now() < loginFail.until; }
function recordLoginFail() {
  loginFail.count += 1;
  if (loginFail.count >= LOGIN_MAX_ATTEMPTS) {
    loginFail.until = Date.now() + LOGIN_LOCK_MS;
    loginFail.count = 0;
  }
}
function doLogin(username, password) {
  const u = (username || '').trim();
  const p = (password || '');
  if (loginLocked()) {
    const s = Math.ceil((loginFail.until - Date.now()) / 1000);
    return { ok: false, error: 'Too many wrong attempts. Try again in ' + s + ' seconds.' };
  }
  // 1) Admin / created accounts (password checked against the salted hash).
  const account = db.users.find((x) => x.username.toLowerCase() === u.toLowerCase());
  if (account) {
    if (!account.passwordHash) {
      recordLoginFail();
      return { ok: false, error: 'Admin password is not set up yet. Use "Set admin password" on this page first.' };
    }
    if (verifyPassword(p, account)) {
      loginFail.count = 0;
      setSession({ username: account.username, role: account.role, display: account.display, volunteerId: account.volunteerId || null });
      return { ok: true };
    }
    recordLoginFail();
    return { ok: false, error: 'Wrong username or password.' };
  }
  // 2) Volunteers log in with their name as username and phone number as
  //    password. There is NO fallback password: if the admin has not saved
  //    a phone number for the volunteer, they cannot log in yet.
  const vol = db.volunteers.find((v) => v.name.trim().toLowerCase() === u.toLowerCase());
  if (vol) {
    const expected = (vol.phone || '').trim();
    if (expected && p.trim() === expected) {
      loginFail.count = 0;
      setSession({ username: vol.name, role: 'Volunteer', display: vol.name, volunteerId: vol.id });
      return { ok: true };
    }
    recordLoginFail();
    return { ok: false, error: 'Wrong username or password.' };
  }
  recordLoginFail();
  return { ok: false, error: 'Wrong username or password.' };
}
function doLogout() { setSession(null); renderAll(); showView('public'); }

/* ------------------------- Install (PWA) -------------------------------- */
let deferredPrompt = null;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredPrompt = e;
  const btn = document.getElementById('installBtn');
  if (btn) btn.classList.remove('hidden');
});
window.addEventListener('appinstalled', () => {
  deferredPrompt = null;
  const btn = document.getElementById('installBtn');
  if (btn) btn.classList.add('hidden');
  showToast('App installed — open it from your home screen.');
});
function isIOS() {
  return /iphone|ipad|ipod/i.test(navigator.userAgent) && !window.MSStream;
}
function isStandalone() {
  return window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
}
function setupInstall() {
  const btn = document.getElementById('installBtn');
  if (!btn) return;
  if (isStandalone()) { btn.classList.add('hidden'); return; }
  if (isIOS()) {
    btn.textContent = 'Install App';
    btn.classList.remove('hidden');
    btn.onclick = () => {
      document.getElementById('iosInstallHint').classList.remove('hidden');
    };
    return;
  }
  btn.onclick = async () => {
    if (!deferredPrompt) {
      showToast('Install is not available in this browser yet. Use Chrome on Android, or Share → Add to Home Screen on iPhone.');
      return;
    }
    deferredPrompt.prompt();
    const choice = await deferredPrompt.userChoice;
    if (choice.outcome === 'accepted') showToast('Installed — open it from your home screen.');
    deferredPrompt = null;
    btn.classList.add('hidden');
  };
}

/* ------------------------- Helpers -------------------------------------- */
function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}
function showToast(msg) {
  let t = $('toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'toast';
    t.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#1d2456;color:#eef2ff;border:1px solid #2e3766;border-radius:10px;padding:10px 16px;z-index:99;max-width:90%;';
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(t._timer);
  t._timer = setTimeout(() => { t.style.display = 'none'; }, 3500);
}
function pill(text, cls) { return '<span class="pill ' + cls + '">' + esc(text) + '</span>'; }
function statusPill(s) {
  const cls = s === 'Done' ? 'done' : (s === 'In progress' ? 'in-progress' : 'not-started');
  return pill(s, cls);
}

/* ------------------------- Navigation ----------------------------------- */
const TABS = [
  ['dashboard', 'Dashboard', 'login'],
  ['volunteers', 'Volunteers', 'login'],
  ['teams', 'Core Teams', 'login'],
  ['tasks', 'Tasks', 'login'],
  ['pteams', 'Participating Teams', 'login'],
  ['problems', 'Problem Statements', 'login'],
  ['judging', 'Judging & Scores', 'login'],
  ['schedule', 'Schedule', 'login'],
  ['event', 'Event Details', 'any'],
  ['admin', 'Admin', 'admin']
];
let currentView = 'public';

/* First-run admin setup: if no admin password exists yet, show the setup
   form instead of the login form. */
function renderLogin() {
  const needSetup = !adminPasswordIsSet();
  $('setupForm').classList.toggle('hidden', !needSetup);
  $('loginForm').classList.toggle('hidden', needSetup);
  $('loginError').textContent = '';
  $('setupError').textContent = '';
}

function showView(name) {
  const user = currentUser();
  if (name === 'admin' && !isAdmin()) { showToast('Admin only — log in as admin to open this page.'); return; }
  // Volunteer (mobile app) experience: only Home, My Tasks, My Team, Schedule, Event.
  if (user && user.role === 'Volunteer' && ['dashboard', 'volunteers', 'pteams', 'problems', 'judging', 'admin'].includes(name)) {
    showToast('That page is for admins — opening your home screen instead.');
    name = 'vhome';
  }
  if (TABS.some((t) => t[0] === name && t[2] === 'login') && !user) { name = 'login'; }
  if (name === 'login') renderLogin();
  currentView = name;
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  const el = $('view-' + name);
  if (el) el.classList.add('active');
  renderTabs();
  renderView(name);
  window.scrollTo(0, 0);
}

function renderTabs() {
  const user = currentUser();
  const nav = $('tabs');
  let html = '';
  if (!user) {
    html += '<button type="button" data-view="public">Home</button>';
    html += '<button type="button" data-view="event">Event Details</button>';
    html += '<button type="button" data-view="login">Log in</button>';
  } else if (user.role === 'Volunteer') {
    // VOLUNTEER = MOBILE APP: simple home, big touch targets, nothing extra.
    const volTabs = [
      ['vhome', 'Home'], ['tasks', 'My Tasks'], ['schedule', 'Schedule'], ['event', 'Event Details']
    ];
    volTabs.forEach(([id, label]) => {
      html += '<button type="button" data-view="' + id + '"' +
        (currentView === id ? ' class="active"' : '') + '>' + label + '</button>';
    });
  } else {
    TABS.forEach(([id, label, need]) => {
      if (need === 'admin' && !isAdmin()) return;
      const classes = [];
      if (currentView === id) classes.push('active');
      if (need === 'admin') classes.push('admin-only');
      html += '<button type="button" data-view="' + id + '"' +
        (classes.length ? ' class="' + classes.join(' ') + '"' : '') + '>' + label + '</button>';
    });
  }
  nav.innerHTML = html;
  nav.querySelectorAll('button').forEach((b) => {
    b.addEventListener('click', () => showView(b.getAttribute('data-view')));
  });
  const box = $('userBox');
  if (user) {
    box.innerHTML = '<span>' + esc(user.display) + ' (' + esc(user.role) + ')</span>' +
      '<button type="button" class="small secondary" id="logoutBtn">Log out</button>' +
      (isAdmin() ? '<button type="button" class="small secondary" id="changePassBtn2">Change password</button>' : '');
    $('logoutBtn').addEventListener('click', doLogout);
    const cp = $('changePassBtn2');
    if (cp) cp.addEventListener('click', changePassword);
  } else {
    box.innerHTML = '';
  }
}

function renderView(name) {
  if (name === 'vhome') { renderVolunteerHome(); return; }
  if (name === 'public' || name === 'event') renderEventDetails();
  if (name === 'dashboard') renderDashboard();
  if (name === 'volunteers') renderVolunteers();
  if (name === 'teams') renderWorkAreas();
  if (name === 'tasks') renderTasks();
  if (name === 'pteams') renderPTeams();
  if (name === 'problems') renderProblems();
  if (name === 'judging') renderJudging();
  if (name === 'schedule') renderSchedule();
  if (name === 'admin') renderAdmin();
}

/* ------------------------- Dashboard ------------------------------------ */
function taskProgress() {
  const total = db.tasks.length;
  const done = db.tasks.filter((t) => t.status === 'Done').length;
  return { total, done, pct: total ? Math.round((done / total) * 100) : 0 };
}
function renderDashboard() {
  const tp = taskProgress();
  $('overallBar').style.width = tp.pct + '%';
  $('overallText').textContent = 'Overall task progress: ' + tp.done + ' / ' + tp.total + ' done (' + tp.pct + '%)';
  const vols = db.volunteers.filter((v) => v.name.indexOf('TBD') !== 0).length;
  const totalVols = db.volunteers.length;
  const paid = db.pteams.filter((t) => t.payment === 'Paid').length;
  const selected = db.pteams.filter((t) => t.screening === 'Selected').length;
  $('statGrid').innerHTML =
    statBox(totalVols, 'Volunteers listed') +
    statBox(vols, 'Named volunteers') +
    statBox('40', 'Teams (finale)') +
    statBox('20 / 20', 'AgriTech / HealthTech') +
    statBox(tp.done + ' / ' + tp.total, 'Tasks done') +
    statBox(paid + ' / 40', 'Teams paid') +
    statBox(selected + ' / 40', 'Teams selected') +
    statBox('Rs 70,000', 'Prize pool');
  $('facultyTable').innerHTML =
    '<tr><th>Work Area</th><th>Faculty Member</th><th>Team Leader</th><th>Volunteers</th><th>Status</th></tr>' +
    db.workAreas.map((w) => {
      const count = db.volunteers.filter((v) => v.team === w.name).length;
      const done = db.tasks.filter((t) => t.team === w.name && t.status === 'Done').length;
      const tot = db.tasks.filter((t) => t.team === w.name).length;
      return '<tr><td>' + esc(w.name) + '</td><td>' + esc(w.faculty) + '</td><td>' + esc(w.leader) + '</td><td>' + count + '</td><td>' +
        (tot ? done + '/' + tot + ' tasks done' : 'No tasks yet') + '</td></tr>';
    }).join('');
}
function statBox(num, lbl) {
  return '<div class="card stat"><div class="num">' + esc(num) + '</div><div class="lbl">' + esc(lbl) + '</div></div>';
}

/* ------------------------- Event details / public ----------------------- */
function renderEventDetails() {
  const html =
    '<h3>About</h3><p>YMIM, Karad presents <b>Innoverse 2027</b> — the first-ever inter-college hackathon hosted by Bharati Vidyapeeth\'s Yashwantrao Mohite Institute of Management, Karad. 36 hours. 40 teams. 2 tracks. One mission: build working software solutions for real problems from our own region.</p>' +
    '<h3>Key facts</h3><ul>' +
    '<li><b>Dates:</b> 22–23 January 2027 (Friday–Saturday), 36 hours, offline on campus</li>' +
    '<li><b>Registration opens:</b> 25 December 2026 &middot; <b>Fee:</b> Rs 1,200 per team</li>' +
    '<li><b>Screening PPT deadline:</b> 12 January 2027 &middot; <b>Final 40 announced:</b> 14 January 2027</li>' +
    '<li><b>Teams:</b> 40 in the finale, size 2–4, UG/PG, cross-college teams allowed, software-only</li>' +
    '<li><b>Tracks (only 2):</b> AgriTech (20 teams, 5 problems) and HealthTech (20 teams, 5 problems); 4 teams per problem</li>' +
    '<li><b>Problem statements</b> are revealed on the event day; tracks are known beforehand</li>' +
    '<li><b>Flow:</b> Top 5 per track → 10 teams → Aptitude (50 marks) → Top 3 → Implementation Presentation (3 main judges)</li>' +
    '<li><b>Judges:</b> 10 alumni + 3 main judges for the final = 13</li>' +
    '<li><b>Judging (out of 100):</b> Innovation 25, Technical Implementation 25, Real-World Impact 20, Feasibility 15, Presentation &amp; Demo 15</li>' +
    '<li><b>Prizes:</b> Rs 70,000 total — 1st Rs 40,000, 2nd Rs 20,000, 3rd Rs 10,000</li>' +
    '<li><b>Faculty Coordinator:</b> Hanmant Namdeo Renushe Sir &middot; <b>Director:</b> Prof. Dr. Ajim Shaikh</li>' +
    '<li><b>Funding:</b> provided by the college. No sponsorship.</li></ul>' +
    '<h3>Rules (summary)</h3><ul><li>Software-only. All code is written during the 36 hours at the event.</li>' +
    '<li>Public or synthetic data only. Original work only — plagiarism means disqualification.</li>' +
    '<li>Teams must be present on campus for the full finale. The judges\' decision is final.</li></ul>';
  const pub = $('publicEvent');
  if (pub) pub.innerHTML = '<div class="card">' + html + '</div>';
  $('eventDetails').innerHTML = html;
}

/* ------------------------- Volunteers ----------------------------------- */
let editingVolId = null;

function fillVolTeamSelects() {
  const opts = db.workAreas.map((w) => '<option>' + esc(w.name) + '</option>').join('');
  $('volTeam').innerHTML = opts;
  $('volTeamFilter').innerHTML = '<option value="">All teams</option>' + opts;
}
function renderVolunteers() {
  fillVolTeamSelects();
  const q = ($('volSearch').value || '').toLowerCase();
  const tf = $('volTeamFilter').value, rf = $('volRoleFilter').value, sf = $('volStatusFilter').value;
  const rows = db.volunteers.filter((v) =>
    (!q || (v.name + ' ' + v.phone + ' ' + v.work).toLowerCase().includes(q)) &&
    (!tf || v.team === tf) && (!rf || v.role === rf) && (!sf || v.status === sf));
  const rowsHtml = rows.map((v) => {
      const mine = currentUser() && currentUser().volunteerId === v.id;
      const canEdit = isAdmin() || mine;
      return '<tr><td>' + esc(v.name) + '</td><td>' + esc(v.phone) + '</td><td>' + esc(v.team) + '</td><td>' + esc(v.role) + '</td><td>' + esc(v.work) + '</td><td>' + statusPill(v.status) + '</td><td>' +
        (canEdit ? '<button type="button" class="small secondary" onclick="editVolunteer(\'' + v.id + '\')">Edit</button> ' : '') +
        (isAdmin() ? '<button type="button" class="small danger" onclick="deleteVolunteer(\'' + v.id + '\')">Delete</button>' : '') +
        '</td></tr>';
    }).join('');
  $('volTable').innerHTML =
    '<tr><th>Name</th><th>Phone</th><th>Team</th><th>Role</th><th>Work assigned</th><th>Status</th><th></th></tr>' +
    (rowsHtml || '<tr><td colspan="7">No volunteers match. Add one above.</td></tr>');
}
function editVolunteer(id) {
  const v = db.volunteers.find((x) => x.id === id);
  if (!v) return;
  if (!isAdmin() && !(currentUser() && currentUser().volunteerId === id)) {
    showToast('Volunteers can only edit their own record.'); return;
  }
  editingVolId = id;
  $('volName').value = v.name; $('volPhone').value = v.phone;
  $('volTeam').value = v.team; $('volRole').value = v.role;
  $('volWork').value = v.work; $('volStatus').value = v.status;
  $('volSubmit').textContent = 'Save changes';
  $('volCancelEdit').classList.remove('hidden');
  window.scrollTo(0, 0);
}
function deleteVolunteer(id) {
  if (!isAdmin()) { showToast('Admin only.'); return; }
  if (!confirm('Delete this volunteer?')) return;
  db.volunteers = db.volunteers.filter((v) => v.id !== id);
  saveDB(); renderVolunteers(); renderDashboard();
}

/* ------------------------- Work areas / core teams ---------------------- */
function renderWorkAreas() {
  $('workAreaCards').innerHTML = db.workAreas.map((w) => {
    const vols = db.volunteers.filter((v) => v.team === w.name);
    const named = vols.filter((v) => v.name.indexOf('TBD') !== 0);
    const t = db.tasks.filter((x) => x.team === w.name);
    const done = t.filter((x) => x.status === 'Done').length;
    const pct = t.length ? Math.round((done / t.length) * 100) : 0;
    return '<div class="card"><h3>' + esc(w.name) + '</h3>' +
      '<p class="muted">Size: ' + esc(w.size) + (w.note ? ' &middot; ' + esc(w.note) : '') + '</p>' +
      '<p><b>Faculty Member (1):</b> ' + esc(w.faculty) + '</p>' +
      '<p><b>Team Leader (1):</b> ' + esc(w.leader) + '</p>' +
      '<p><b>Volunteers:</b> ' + named.length + ' named / ' + vols.length + ' listed</p>' +
      '<ul>' + vols.map((v) => '<li>' + esc(v.name) + ' — ' + esc(v.role) + ' — ' + statusPill(v.status) + '</li>').join('') + '</ul>' +
      '<div class="bar"><div style="width:' + pct + '%"></div></div>' +
      '<p class="muted">' + done + ' / ' + t.length + ' tasks done (' + pct + '%)</p>' +
      (isAdmin() ? '<button type="button" class="small secondary" onclick="editWorkArea(\'' + w.id + '\')">Edit faculty / leader</button>' : '') +
      '</div>';
  }).join('');
}
function editWorkArea(id) {
  const w = db.workAreas.find((x) => x.id === id);
  if (!w || !isAdmin()) return;
  const faculty = prompt('Faculty member (1) for ' + w.name + ':', w.faculty);
  if (faculty === null) return;
  const leader = prompt('Team leader for ' + w.name + ':', w.leader);
  if (leader === null) return;
  w.faculty = clampStr(faculty.trim(), MAXLEN.name, 'TBD');
  w.leader = clampStr(leader.trim(), MAXLEN.name, 'TBD');
  saveDB(); renderWorkAreas(); renderDashboard();
  showToast('Saved for ' + w.name + '.');
}

/* ------------------------- Tasks ---------------------------------------- */
function renderTasks() {
  if (!currentUser()) return; // tasks view requires a login (see showView)
  const teamOpts = db.workAreas.map((w) => '<option>' + esc(w.name) + '</option>').join('');
  $('taskTeam').innerHTML = teamOpts;
  $('taskTeamFilter').innerHTML = '<option value="">All work areas</option>' + teamOpts;
  const tf = $('taskTeamFilter').value, sf = $('taskStatusFilter').value;
  const mineOnly = !isAdmin();
  const myName = mineOnly ? (currentUser().display || '').trim().toLowerCase() : '';
  const groups = db.workAreas.filter((w) => !tf || w.name === tf);
  $('taskLists').innerHTML = groups.map((w) => {
    const list = db.tasks.filter((t) => t.team === w.name && (!sf || t.status === sf) &&
      (!mineOnly || (t.assignee || '').trim().toLowerCase() === myName));
    const done = db.tasks.filter((t) => t.team === w.name && t.status === 'Done').length;
    const tot = db.tasks.filter((t) => t.team === w.name).length;
    const pct = tot ? Math.round((done / tot) * 100) : 0;
    return '<h3>' + esc(w.name) + ' — ' + done + '/' + tot + ' done</h3>' +
      '<div class="bar" style="margin-bottom:8px"><div style="width:' + pct + '%"></div></div>' +
      (list.length ? '<table><tr><th></th><th>Task</th><th>Assigned to</th><th>Deadline</th><th>Status</th><th></th></tr>' +
        list.map((t) => {
          const mine = currentUser() && t.assignee && currentUser().display && t.assignee.trim().toLowerCase() === currentUser().display.trim().toLowerCase();
          const canChange = isAdmin() || mine;
          return '<tr><td><input type="checkbox" ' + (t.status === 'Done' ? 'checked' : '') +
            (canChange ? ' onchange="toggleTask(\'' + t.id + '\', this.checked)"' : ' disabled') + '></td>' +
            '<td>' + esc(t.name) + '</td><td>' + esc(t.assignee || '—') + '</td><td>' + esc(t.deadline || '—') + '</td><td>' + statusPill(t.status) + '</td>' +
            '<td>' + (isAdmin() ? '<button type="button" class="small secondary" onclick="cycleTaskStatus(\'' + t.id + '\')">Change status</button> <button type="button" class="small danger" onclick="deleteTask(\'' + t.id + '\')">Delete</button>' : '') + '</td></tr>';
        }).join('') + '</table>' : '<p class="muted">No tasks in this area yet.</p>');
  }).join('');
}
function toggleTask(id, checked) {
  const t = db.tasks.find((x) => x.id === id);
  if (!t) return;
  const u = currentUser();
  const mine = u && (t.assignee || '').trim().toLowerCase() === (u.display || '').trim().toLowerCase();
  if (!isAdmin() && !mine) {
    showToast('This task is not assigned to you.');
    renderTasks(); // put the checkbox back the way it was
    return;
  }
  t.status = checked ? 'Done' : 'Not started';
  saveDB(); renderTasks(); renderDashboard();
}
function cycleTaskStatus(id) {
  const t = db.tasks.find((x) => x.id === id);
  if (!t || !isAdmin()) return;
  t.status = t.status === 'Not started' ? 'In progress' : (t.status === 'In progress' ? 'Done' : 'Not started');
  saveDB(); renderTasks(); renderDashboard();
}
function deleteTask(id) {
  if (!isAdmin() || !confirm('Delete this task?')) return;
  db.tasks = db.tasks.filter((t) => t.id !== id);
  saveDB(); renderTasks(); renderDashboard();
}

/* ------------------------- Volunteer home (mobile-first) ---------------- */
function myVolunteerRecord() {
  const u = currentUser();
  if (!u || !u.volunteerId) return null;
  return db.volunteers.find((v) => v.id === u.volunteerId) || null;
}
function myTasks() {
  const u = currentUser();
  if (!u) return [];
  const name = (u.display || '').trim().toLowerCase();
  return db.tasks.filter((t) => (t.assignee || '').trim().toLowerCase() === name);
}
function renderVolunteerHome() {
  if (!currentUser()) return; // volunteer home requires a login (see showView)
  const v = myVolunteerRecord();
  const tasks = myTasks();
  const done = tasks.filter((t) => t.status === 'Done').length;
  const area = v ? db.workAreas.find((w) => w.name === v.team) : null;
  const teamMates = v ? db.volunteers.filter((x) => x.team === v.team) : [];
  $('vhome').innerHTML =
    '<div class="card" style="text-align:center"><h2>Hello, ' + esc(v ? v.name : 'Volunteer') + '</h2>' +
    '<p class="muted">' + esc(v ? v.team + ' &middot; ' + v.role : '') + '</p>' +
    '<p><b>' + done + ' / ' + tasks.length + '</b> of your tasks done</p>' +
    '<div class="bar"><div style="width:' + (tasks.length ? Math.round((done / tasks.length) * 100) : 0) + '%"></div></div></div>' +
    '<div class="grid cols-2">' +
    '<button type="button" class="big-btn" onclick="showView(\'tasks\')">My Tasks (' + (tasks.length - done) + ' left)</button>' +
    '<button type="button" class="big-btn" onclick="showView(\'teams\')">My Team</button>' +
    '<button type="button" class="big-btn" onclick="showView(\'schedule\')">Schedule</button>' +
    '<button type="button" class="big-btn" onclick="showView(\'event\')">Event Details</button>' +
    '</div>' +
    '<div class="card"><h3>My assigned tasks — tap to update</h3>' +
    (tasks.length ? tasks.map((t) =>
      '<div class="inline" style="justify-content:space-between;border-bottom:1px solid var(--border);padding:10px 0">' +
      '<div><b>' + esc(t.name) + '</b><br><small>' + esc(t.team) + (t.deadline ? ' &middot; due ' + esc(t.deadline) : '') + '</small></div>' +
      '<button type="button" class="big-btn" style="flex:0 0 auto" onclick="cycleMyTask(\'' + t.id + '\')">' + esc(t.status) + ' — tap to change</button>' +
      '</div>').join('') : '<p class="muted">No tasks assigned to you yet. Ask your team leader.</p>') +
    '</div>' +
    (v ? '<div class="card"><h3>My work area — ' + esc(v.team) + '</h3>' +
      '<p><b>Faculty Member:</b> ' + esc(area ? area.faculty : 'TBD') + '</p>' +
      '<p><b>Team Leader:</b> ' + esc(area ? area.leader : 'TBD') + '</p>' +
      '<p><b>My work:</b> ' + esc(v.work) + '</p>' +
      '<p><b>Team members (' + teamMates.length + '):</b> ' + teamMates.map((x) => esc(x.name) + ' (' + esc(x.role) + ')').join(', ') + '</p></div>' : '');
}
function cycleMyTask(id) {
  const t = db.tasks.find((x) => x.id === id);
  if (!t) return;
  const u = currentUser();
  const mine = u && (t.assignee || '').trim().toLowerCase() === (u.display || '').trim().toLowerCase();
  if (!isAdmin() && !mine) { showToast('This task is not assigned to you.'); return; }
  t.status = t.status === 'Not started' ? 'In progress' : (t.status === 'In progress' ? 'Done' : 'Not started');
  saveDB(); renderVolunteerHome(); renderTasks();
}

/* ------------------------- Participating teams -------------------------- */
function renderPTeams() {
  const tf = $('ptTrackFilter').value, pf = $('ptProblemFilter').value;
  const q = ($('ptSearch').value || '').toLowerCase();
  const rows = db.pteams.filter((t) =>
    (!tf || t.track === tf) && (!pf || String(t.problem) === pf) &&
    (!q || (t.name + ' ' + t.college).toLowerCase().includes(q)));
  $('ptTable').innerHTML =
    '<tr><th>#</th><th>Team</th><th>College</th><th>Track</th><th>Problem</th><th>Members</th><th>Contact</th><th>Payment</th><th>Screening</th><th></th></tr>' +
    rows.map((t) =>
      '<tr><td>' + t.slot + '</td><td>' + esc(t.name) + '</td><td>' + esc(t.college) + '</td><td>' + esc(t.track) + '</td><td>' + t.problem + '</td><td>' + esc(t.members) + '</td><td>' + esc(t.contact) + '</td><td>' + pill(t.payment, t.payment === 'Paid' ? 'paid' : 'pending') + '</td><td>' + pill(t.screening, t.screening === 'Selected' ? 'selected' : 'waitlist') + '</td><td>' +
      (isAdmin() ? '<button type="button" class="small secondary" onclick="editPTeam(' + t.slot + ')">Edit</button>' : '') + '</td></tr>'
    ).join('');
}
function editPTeam(slot) {
  const t = db.pteams.find((x) => x.slot === slot);
  if (!t || !isAdmin()) return;
  const name = prompt('Team name:', t.name); if (name === null) return;
  const college = prompt('College:', t.college); if (college === null) return;
  const track = prompt('Track (AgriTech / HealthTech):', t.track); if (track === null) return;
  const payment = prompt('Payment (Paid / Pending):', t.payment); if (payment === null) return;
  const screening = prompt('Screening (Selected / Waitlist):', t.screening); if (screening === null) return;
  t.name = clampStr(name.trim(), MAXLEN.name, t.name);
  t.college = clampStr(college.trim(), MAXLEN.college, t.college);
  if (track === 'AgriTech' || track === 'HealthTech') t.track = track;
  if (payment === 'Paid' || payment === 'Pending') t.payment = payment;
  if (screening === 'Selected' || screening === 'Waitlist') t.screening = screening;
  saveDB(); renderPTeams(); renderDashboard();
}

/* ------------------------- Problem statements --------------------------- */
function renderProblems() {
  $('problemCards').innerHTML = db.problems.map((p) => {
    const teams = db.pteams.filter((t) => t.track === p.track && t.problem === p.num);
    return '<div class="card"><h3>' + esc(p.track) + ' — Problem ' + p.num + '</h3>' +
      '<p><b>' + esc(p.title) + '</b></p><p class="muted">' + esc(p.description) + '</p>' +
      '<p><b>Teams assigned (4):</b></p><ul>' +
      teams.map((t) => '<li>Team ' + t.slot + ' — ' + esc(t.name) + ' (' + esc(t.college) + ')</li>').join('') +
      '</ul>' +
      (isAdmin() ? '<button type="button" class="small secondary" onclick="editProblem(\'' + p.id + '\')">Edit title / description</button>' : '') +
      '</div>';
  }).join('');
}
function editProblem(id) {
  const p = db.problems.find((x) => x.id === id);
  if (!p || !isAdmin()) return;
  const title = prompt('Problem title:', p.title); if (title === null) return;
  const desc = prompt('Problem description:', p.description); if (desc === null) return;
  p.title = clampStr(title.trim(), MAXLEN.title, p.title);
  p.description = clampStr(desc.trim(), MAXLEN.desc, p.description);
  saveDB(); renderProblems();
}

/* ------------------------- Judging & scores ----------------------------- */
function topByAptitude(n) {
  return db.pteams
    .map((t) => ({ slot: t.slot, name: t.name, score: db.aptitude[t.slot] }))
    .filter((x) => x.score !== undefined && x.score !== null && x.score !== '')
    .sort((a, b) => Number(b.score) - Number(a.score))
    .slice(0, n);
}
function renderJudging() {
  $('judgeTable').innerHTML =
    '<tr><th>Name</th><th>Role</th><th></th></tr>' +
    db.judges.map((j) =>
      '<tr><td>' + esc(j.name) + '</td><td>' + esc(j.role) + '</td><td>' +
      (isAdmin() ? '<button type="button" class="small danger" onclick="deleteJudge(\'' + j.id + '\')">Delete</button>' : '') + '</td></tr>'
    ).join('');
  $('aptTable').innerHTML =
    '<tr><th>#</th><th>Team</th><th>Track</th><th>Aptitude / 50</th></tr>' +
    db.pteams.map((t) =>
      '<tr><td>' + t.slot + '</td><td>' + esc(t.name) + '</td><td>' + esc(t.track) + '</td><td>' +
      (isAdmin()
        ? '<input type="number" min="0" max="50" style="max-width:90px;margin:0" value="' + esc(db.aptitude[t.slot] === undefined ? '' : db.aptitude[t.slot]) + '" onchange="setAptitude(' + t.slot + ', this.value)">'
        : esc(db.aptitude[t.slot] === undefined ? '—' : db.aptitude[t.slot])) + '</td></tr>'
    ).join('');
  const top10 = topByAptitude(10);
  const top3 = top10.slice(0, 3);
  $('presTable').innerHTML =
    '<tr><th>Team</th><th>Innovation /25</th><th>Technical /25</th><th>Impact /20</th><th>Feasibility /15</th><th>Presentation /15</th><th>Total /100</th></tr>' +
    (top3.length ? top3.map((x) => {
      const s = db.presentation[x.slot] || {};
      const total = ['innovation', 'technical', 'impact', 'feasibility', 'presentation']
        .reduce((a, k) => a + (Number(s[k]) || 0), 0);
      const cell = (key, max) => isAdmin()
        ? '<input type="number" min="0" max="' + max + '" style="max-width:70px;margin:0" value="' + esc(s[key] === undefined ? '' : s[key]) + '" onchange="setPresentation(' + x.slot + ', \'' + key + '\', this.value)">'
        : esc(s[key] === undefined ? '—' : s[key]);
      return '<tr><td>Team ' + x.slot + ' — ' + esc(x.name) + '</td>' + cell('innovation', 25) + cell('technical', 25) + cell('impact', 20) + cell('feasibility', 15) + cell('presentation', 15) + '<td><b>' + total + '</b></td></tr>';
    }).join('') : '<tr><td colspan="7">Enter Aptitude marks above — the top 3 teams will appear here.</td></tr>');
  const ranked = top3.map((x) => {
    const s = db.presentation[x.slot] || {};
    const total = ['innovation', 'technical', 'impact', 'feasibility', 'presentation'].reduce((a, k) => a + (Number(s[k]) || 0), 0);
    return { slot: x.slot, name: x.name, total };
  }).sort((a, b) => b.total - a.total);
  const prizes = ['Rs 40,000 — 1st Prize', 'Rs 20,000 — 2nd Prize', 'Rs 10,000 — 3rd Prize'];
  $('ranking').innerHTML = ranked.length
    ? '<ol>' + ranked.map((r, i) => '<li><b>Team ' + r.slot + ' — ' + esc(r.name) + '</b> — ' + r.total + ' / 100 — ' + prizes[i] + '</li>').join('') + '</ol>'
    : '<p class="muted">No presentation scores yet.</p>';
}
function setAptitude(slot, val) {
  if (!isAdmin()) return;
  const n = Number(val);
  if (val === '' || val === null) delete db.aptitude[slot];
  else if (!isNaN(n) && n >= 0 && n <= 50) db.aptitude[slot] = n;
  else { showToast('Aptitude marks must be 0–50.'); renderJudging(); return; }
  saveDB(); renderJudging();
}
function setPresentation(slot, key, val) {
  if (!isAdmin()) return;
  const max = { innovation: 25, technical: 25, impact: 20, feasibility: 15, presentation: 15 }[key];
  const n = Number(val);
  if (!db.presentation[slot]) db.presentation[slot] = {};
  if (val === '' || val === null) delete db.presentation[slot][key];
  else if (!isNaN(n) && n >= 0 && n <= max) db.presentation[slot][key] = n;
  else { showToast('Marks must be 0–' + max + ' for this criterion.'); renderJudging(); return; }
  saveDB(); renderJudging();
}
function deleteJudge(id) {
  if (!isAdmin() || !confirm('Delete this judge?')) return;
  db.judges = db.judges.filter((j) => j.id !== id);
  saveDB(); renderJudging();
}

/* ------------------------- Schedule ------------------------------------- */
function renderSchedule() {
  const items = [
    ['25 December 2026', 'Registration opens (Rs 1,200 per team)'],
    ['12 January 2027', 'Screening PPT submission deadline'],
    ['14 January 2027', 'Final 40 teams announced'],
    ['22 January 2027 — Day 1', 'Inauguration, problem statements revealed, 36-hour build begins'],
    ['23 January 2027 — Day 2', 'Build continues, mentoring, final demos, Aptitude round, Implementation Presentations, results & prizes']
  ];
  $('scheduleList').innerHTML = '<ul>' + items.map(([d, t]) => '<li><b>' + esc(d) + ':</b> ' + esc(t) + '</li>').join('') + '</ul>' +
    '<p class="muted">Hour-by-hour event-day schedule is an editable placeholder — the core team will fill it in once the faculty confirms timings.</p>';
}

/* ------------------------- Admin ---------------------------------------- */
function renderAdmin() {
  const tp = taskProgress();
  const paid = db.pteams.filter((t) => t.payment === 'Paid').length;
  const selected = db.pteams.filter((t) => t.screening === 'Selected').length;
  const aptCount = Object.keys(db.aptitude).length;
  const presCount = Object.keys(db.presentation).length;
  $('adminStats').innerHTML =
    statBox(db.volunteers.length, 'Volunteers') +
    statBox('40', 'Teams') +
    statBox(tp.done + ' / ' + tp.total, 'Tasks done') +
    statBox(paid + ' paid / ' + selected + ' selected', 'Teams') +
    statBox(db.workAreas.length, 'Work areas') +
    statBox(aptCount + ' / 40', 'Aptitude scores entered') +
    statBox(presCount + ' / 3', 'Presentation scores entered') +
    statBox('Rs 70,000', 'Prize pool');
  $('adminProgress').innerHTML = db.workAreas.map((w) => {
    const t = db.tasks.filter((x) => x.team === w.name);
    const done = t.filter((x) => x.status === 'Done').length;
    const pct = t.length ? Math.round((done / t.length) * 100) : 0;
    const vols = db.volunteers.filter((v) => v.team === w.name).length;
    return '<p><b>' + esc(w.name) + '</b> — Faculty: ' + esc(w.faculty) + ' — Leader: ' + esc(w.leader) + ' — ' + vols + ' volunteers — ' + done + '/' + t.length + ' tasks (' + pct + '%)</p>' +
      '<div class="bar" style="margin-bottom:10px"><div style="width:' + pct + '%"></div></div>';
  }).join('');
  renderAdminTable('adminVolTable', 'adminVolSearch', db.volunteers,
    ['Name', 'Phone', 'Team', 'Role', 'Work', 'Status'],
    (v) => [v.name, v.phone, v.team, v.role, v.work, v.status]);
  renderAdminTable('adminTaskTable', 'adminTaskSearch', db.tasks,
    ['Task', 'Work area', 'Assignee', 'Deadline', 'Status'],
    (t) => [t.name, t.team, t.assignee, t.deadline, t.status]);
  renderAdminTable('adminTeamTable', 'adminTeamSearch', db.pteams,
    ['#', 'Team', 'College', 'Track', 'Problem', 'Payment', 'Screening'],
    (t) => [String(t.slot), t.name, t.college, t.track, String(t.problem), t.payment, t.screening]);
  const top10 = topByAptitude(10);
  $('adminJudging').innerHTML =
    '<p>Aptitude scores entered: <b>' + aptCount + '</b> (top 10 teams: ' + (top10.map((x) => 'Team ' + x.slot).join(', ') || 'none yet') + ')</p>' +
    '<p>Presentation scores entered: <b>' + presCount + '</b> (top 3 teams need them)</p>' +
    '<p>Judges: <b>' + db.judges.filter((j) => j.role === 'Alumni Judge').length + '</b> alumni + <b>' + db.judges.filter((j) => j.role === 'Main Judge (Final)').length + '</b> main judges</p>';
}
function renderAdminTable(tableId, searchId, rows, headers, getCells) {
  const q = ($(searchId).value || '').toLowerCase();
  const filtered = rows.filter((r) => !q || getCells(r).join(' ').toLowerCase().includes(q));
  $(tableId).innerHTML = '<tr>' + headers.map((h) => '<th>' + esc(h) + '</th>').join('') + '</tr>' +
    (filtered.map((r) => '<tr>' + getCells(r).map((c) => '<td>' + esc(c) + '</td>').join('') + '</tr>').join('') ||
     '<tr><td colspan="' + headers.length + '">No matches.</td></tr>');
}

/* ------------------------- Password / export / reset -------------------- */
function changePassword() {
  if (!isAdmin()) { showToast('Admin only.'); return; }
  const cur = prompt('Current admin password:');
  if (cur === null) return;
  const admin = db.users.find((u) => u.username === 'admin');
  if (!admin || !verifyPassword(cur, admin)) { showToast('Current password is wrong.'); return; }
  const next = prompt('New admin password (at least 8 characters):');
  if (next === null) return;
  if (!next || next.length < 8) { showToast('Password must be at least 8 characters.'); return; }
  admin.salt = makeSalt();
  admin.passwordHash = hashPassword(next, admin.salt);
  saveDB();
  showToast('Admin password changed. Remember the new password.');
}
function exportData() {
  if (!isAdmin()) { showToast('Admin only.'); return; }
  const blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'innoverse-2027-data.json';
  a.click();
  URL.revokeObjectURL(a.href);
}
function resetData() {
  if (!isAdmin()) return;
  if (!confirm('Reset ALL data to the fresh starting state? This deletes every volunteer, task, team and score you entered.')) return;
  localStorage.removeItem(DB_KEY);
  db = loadDB();
  saveDB();
  renderAll();
  showToast('All data has been reset.');
}

/* ------------------------- Countdown ------------------------------------ */
function renderCountdown() {
  const el = $('countdown');
  if (!el) return;
  const diff = EVENT_DATE - new Date();
  if (diff <= 0) { el.textContent = 'The hackathon is on!'; return; }
  const d = Math.floor(diff / 86400000);
  const h = Math.floor((diff % 86400000) / 3600000);
  const m = Math.floor((diff % 3600000) / 60000);
  el.textContent = d + ' days, ' + h + ' hrs, ' + m + ' mins';
}

/* ------------------------- Wiring & init -------------------------------- */
function renderAll() {
  renderTabs();
  renderView(currentView);
  renderCountdown();
}
function wireEvents() {
  $('setupForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const r = setupAdminPassword($('setupPass1').value, $('setupPass2').value);
    if (!r.ok) { $('setupError').textContent = r.error; return; }
    $('setupError').textContent = '';
    $('setupPass1').value = ''; $('setupPass2').value = '';
    showToast('Admin password set — now log in with it.');
    renderLogin();
  });
  $('loginForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const r = doLogin($('loginUser').value, $('loginPass').value);
    if (!r.ok) { $('loginError').textContent = r.error; return; }
    $('loginError').textContent = '';
    const u = currentUser();
    showToast('Welcome, ' + u.display + ' (' + u.role + ').');
    // After the local login, sign in to Firebase anonymously and start
    // real-time sync (Firestore is the shared source of truth from here on).
    ensureFirebaseSync();
    // Login decides the experience: Admin → web dashboard; Volunteer → mobile home.
    showView(u.role === 'Admin' ? 'dashboard' : 'vhome');
  });
  $('volForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const data = {
      name: clampStr($('volName').value.trim(), MAXLEN.name),
      phone: clampStr($('volPhone').value.trim(), MAXLEN.phone),
      team: clampStr($('volTeam').value, MAXLEN.name),
      role: cleanEnum($('volRole').value, VOL_ROLES, 'Volunteer'),
      work: clampStr($('volWork').value.trim(), MAXLEN.work),
      status: cleanEnum($('volStatus').value, STATUSES, 'Not started')
    };
    if (!data.name) { showToast('Name is required.'); return; }
    if (editingVolId) {
      const v = db.volunteers.find((x) => x.id === editingVolId);
      if (!v) { editingVolId = null; return; }
      // Re-check here (not only where the Edit button was clicked):
      // volunteers may edit their own record only, and may NOT change
      // their team or role — only the admin can do that.
      const canEdit = isAdmin() || (currentUser() && currentUser().volunteerId === editingVolId);
      if (!canEdit) { showToast('Volunteers can only edit their own record.'); return; }
      if (!isAdmin()) { data.team = v.team; data.role = v.role; }
      Object.assign(v, data);
      editingVolId = null;
      $('volSubmit').textContent = 'Add volunteer';
      $('volCancelEdit').classList.add('hidden');
      showToast('Volunteer updated.');
    } else {
      if (!isAdmin()) { showToast('Only admins can add volunteers.'); return; }
      if (db.volunteers.length >= MAXCOUNT.volunteers) { showToast('Volunteer list is full.'); return; }
      db.volunteers.push({ id: uid(), ...data });
      showToast('Volunteer added.');
    }
    saveDB();
    e.target.reset();
    renderVolunteers(); renderDashboard();
  });
  $('volCancelEdit').addEventListener('click', () => {
    editingVolId = null;
    $('volForm').reset();
    $('volSubmit').textContent = 'Add volunteer';
    $('volCancelEdit').classList.add('hidden');
  });
  ['volSearch', 'volTeamFilter', 'volRoleFilter', 'volStatusFilter'].forEach((id) => {
    $(id).addEventListener('input', renderVolunteers);
    $(id).addEventListener('change', renderVolunteers);
  });
  $('taskForm').addEventListener('submit', (e) => {
    e.preventDefault();
    if (!isAdmin()) { showToast('Only admins can add tasks.'); return; }
    const name = clampStr($('taskName').value.trim(), MAXLEN.task);
    if (!name) { showToast('Task name is required.'); return; }
    if (db.tasks.length >= MAXCOUNT.tasks) { showToast('Task list is full.'); return; }
    db.tasks.push({
      id: uid(), team: clampStr($('taskTeam').value, MAXLEN.name), name,
      assignee: clampStr($('taskAssignee').value.trim(), MAXLEN.assignee),
      deadline: cleanDate($('taskDeadline').value),
      status: cleanEnum($('taskStatus').value, STATUSES, 'Not started')
    });
    saveDB(); e.target.reset(); renderTasks(); renderDashboard();
    showToast('Task added.');
  });
  ['taskTeamFilter', 'taskStatusFilter'].forEach((id) => {
    $(id).addEventListener('change', renderTasks);
  });
  ['ptTrackFilter', 'ptProblemFilter'].forEach((id) => {
    $(id).addEventListener('change', renderPTeams);
  });
  $('ptSearch').addEventListener('input', renderPTeams);
  $('judgeAdd').addEventListener('click', () => {
    if (!isAdmin()) { showToast('Admin only.'); return; }
    const name = clampStr($('judgeName').value.trim(), MAXLEN.name);
    if (!name) { showToast('Judge name is required.'); return; }
    if (db.judges.length >= MAXCOUNT.judges) { showToast('Judge list is full.'); return; }
    db.judges.push({ id: uid(), name, role: cleanEnum($('judgeRole').value, JUDGE_ROLES, 'Alumni Judge') });
    $('judgeName').value = '';
    saveDB(); renderJudging();
  });
  ['adminVolSearch', 'adminTaskSearch', 'adminTeamSearch'].forEach((id) => {
    $(id).addEventListener('input', renderAdmin);
  });
  $('exportBtn').addEventListener('click', exportData);
  $('resetBtn').addEventListener('click', resetData);
  $('changePassBtn').addEventListener('click', changePassword);
  // If remote data arrived while the user was typing in a form, re-render
  // once they leave the form fields (see applyRemoteData).
  document.addEventListener('focusout', (e) => {
    if (!pendingRemoteRender) return;
    const next = e.relatedTarget;
    const tag = next && next.tagName ? next.tagName : '';
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return;
    pendingRemoteRender = false;
    renderAll();
  });
  setupInstall();
  setInterval(renderCountdown, 60000);
}

/* Test hooks (harmless in production — this is a client-side app, anyone
   can already do all of this from the browser console). Used by the
   automated smoke tests to inspect state and reset the login lockout. */
if (typeof window !== 'undefined') {
  window.__testHooks = {
    getDB: () => db,
    setDB: (d) => { db = d; },
    resetLoginLock: () => { loginFail.count = 0; loginFail.until = 0; },
    sanitizeDB, sha256Hex, hashPassword, verifyPassword, cleanScore, cleanDate
  };
}

document.addEventListener('DOMContentLoaded', () => {
  try {
    if ('serviceWorker' in navigator && navigator.serviceWorker && navigator.serviceWorker.register) {
      navigator.serviceWorker.register('./service-worker.js').catch((e) => {
        console.warn('Service worker not registered (needs http/https hosting):', e);
      });
    }
  } catch (e) {
    console.warn('Service worker registration skipped:', e);
  }
  wireEvents();
  const u = currentUser();
  if (u) {
    // Returning session — restart live sync so this device stays up to date.
    ensureFirebaseSync();
    showView(u.role === 'Admin' ? 'dashboard' : 'vhome');
  } else showView('public');
  renderCountdown();
});
