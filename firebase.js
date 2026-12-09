/* ============================================================================
   Innoverse 2027 Manager — firebase.js (ES module)
   ----------------------------------------------------------------------------
   Firebase wiring for the app. Loaded as a module from index.html:
     <script type="module" src="./firebase.js"></script>

   - Firebase JS SDK v10 (modular, ES modules from the Google CDN).
   - Project: innoverse-2027 (Firestore production mode, asia-south1).
   - All app data lives in ONE Firestore document: collection "app",
     document "main". That document holds the exact same DB object shape
     that loadDB()/saveDB() in app.js use, so the rest of the app does
     not need to know about Firebase at all.
   - After the local login (admin / volunteer), app.js calls
     FirebaseSync.signIn() (anonymous auth) and FirebaseSync.startSync().
     From then on, Firestore is the source of truth with a live onSnapshot
     listener; localStorage stays as the offline cache/fallback.
   - Exposes a single global: window.FirebaseSync. If the CDN cannot be
     reached (offline, blocked), this file fails to load, window.FirebaseSync
     stays undefined, and app.js simply keeps working on localStorage only.
   ----------------------------------------------------------------------------
   CONSOLE STEPS STILL NEEDED (see README.md):
   1. Enable Anonymous sign-in: Firebase console → Authentication →
      Sign-in method → Anonymous → Enable. Without it, signInAnonymously()
      fails and sync stays off.
   2. Publish firestore.rules (in this folder): Firebase console →
      Firestore Database → Rules → paste → Publish. Without it, reads and
      writes are denied by the default rules.
   ============================================================================ */
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import { getFirestore, doc, getDoc, setDoc, onSnapshot } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js';
import { getAuth, signInAnonymously } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

const firebaseConfig = {
  apiKey: 'AIzaSyCIPoK3WjM3Es1M_nz3Jm6mMrBNA7fMdEs',
  authDomain: 'innoverse-2027.firebaseapp.com',
  projectId: 'innoverse-2027',
  storageBucket: 'innoverse-2027.firebasestorage.app',
  messagingSenderId: '269114902305',
  appId: '1:269114902305:web:598fc84cf760a61f192060'
};

const DOC_COLLECTION = 'app';
const DOC_ID = 'main';

let firestore = null;
let auth = null;
let unsub = null;
let pushTimer = null;
/* JSON of the last data we pushed. onSnapshot echoes our own writes back;
   comparing against this lets us ignore our own echo. */
let lastPushedJson = '';
let status = 'off'; // off | connecting | live | error
let statusMessage = '';
const statusListeners = new Set();

function setStatus(s, msg) {
  status = s;
  statusMessage = msg || '';
  statusListeners.forEach((fn) => {
    try { fn(s, statusMessage); } catch (e) { console.warn('[firebase] status listener failed', e); }
  });
}

/* Turn a Firebase error into a plain-language message the user can act on. */
function firebaseErrorMessage(e) {
  if (!e) return 'Unknown Firebase error';
  if (e.code === 'auth/operation-not-allowed' || e.code === 'auth/admin-restricted-operation') {
    return 'Anonymous sign-in is not enabled yet in the Firebase console (Authentication → Sign-in method → Anonymous).';
  }
  if (e.code === 'permission-denied' || (e.message && e.message.indexOf('permission-denied') !== -1)) {
    return 'Firestore rules are blocking access — publish firestore.rules in the Firebase console (Firestore Database → Rules).';
  }
  return e.message || String(e);
}

let app = null;
try {
  app = initializeApp(firebaseConfig);
  firestore = getFirestore(app);
  auth = getAuth(app);
} catch (e) {
  console.error('[firebase] init failed', e);
  setStatus('error', 'Firebase could not start.');
}

/* Sign in anonymously (called after the app's own local login). */
async function signIn() {
  if (!auth) throw new Error('Firebase Auth is not available');
  if (auth.currentUser) return auth.currentUser;
  setStatus('connecting', 'Signing in…');
  try {
    const cred = await signInAnonymously(auth);
    return cred.user;
  } catch (e) {
    setStatus('error', firebaseErrorMessage(e));
    throw e;
  }
}

/* Write the whole DB object to Firestore now. */
function pushNow(data) {
  if (!firestore) return Promise.resolve();
  const ref = doc(firestore, DOC_COLLECTION, DOC_ID);
  const json = JSON.stringify(data);
  // Firestore documents cap at 1 MB — refuse to push an oversized doc
  // instead of failing the write and losing the sync state.
  if (json.length > 950000) {
    setStatus('error', 'Data is too large to sync (Firestore 1 MB limit).');
    return Promise.reject(new Error('Data too large for Firestore'));
  }
  lastPushedJson = json;
  return setDoc(ref, JSON.parse(json)).catch((e) => {
    setStatus('error', firebaseErrorMessage(e));
    throw e;
  });
}

/* Debounced push — many saveDB() calls in a row become one Firestore write. */
function push(data) {
  if (!firestore || !auth || !auth.currentUser) return;
  clearTimeout(pushTimer);
  pushTimer = setTimeout(() => {
    pushNow(data).catch((e) => console.warn('[firebase] push failed', e));
  }, 400);
}

/*
 * Start real-time sync. Must be called after signIn().
 * callbacks: { getLocal() -> current DB object, onRemote(data) }
 * First read: if the shared document exists it wins; if it does not exist
 * yet, the local data is pushed up so this device seeds the shared copy.
 * Then an onSnapshot listener keeps every device in sync live.
 */
async function startSync(callbacks) {
  if (!firestore || !auth || !auth.currentUser) {
    throw new Error('Not signed in to Firebase');
  }
  const ref = doc(firestore, DOC_COLLECTION, DOC_ID);
  setStatus('connecting', 'Connecting to Firestore…');
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const data = snap.data();
      if (data && data.version) {
        lastPushedJson = JSON.stringify(data);
        callbacks.onRemote(data);
      }
    } else {
      const local = callbacks.getLocal();
      if (local) await pushNow(local);
    }
  } catch (e) {
    setStatus('error', firebaseErrorMessage(e));
    throw e;
  }
  if (unsub) unsub();
  unsub = onSnapshot(ref, (snap) => {
    if (!snap.exists()) return;
    const data = snap.data();
    const json = JSON.stringify(data);
    if (json === lastPushedJson) return; // our own write echoing back
    lastPushedJson = json;
    setStatus('live', 'Live sync on');
    callbacks.onRemote(data);
  }, (err) => {
    setStatus('error', firebaseErrorMessage(err));
    console.error('[firebase] listener error', err);
  });
  setStatus('live', 'Live sync on');
}

window.FirebaseSync = {
  signIn,
  startSync,
  push,
  onStatus(fn) {
    statusListeners.add(fn);
    return () => statusListeners.delete(fn);
  },
  getStatus() { return { status, message: statusMessage }; },
  isSignedIn() { return !!(auth && auth.currentUser); }
};
