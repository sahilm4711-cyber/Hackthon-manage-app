# Innoverse 2027 Manager

Volunteer & work management app for **Innoverse 2027** — *Enter the Universe of Innovation* — the first inter-college hackathon at YMIM, Karad (22–23 January 2027, 36 hours, 40 teams).

One codebase, two experiences, installable as a mobile app and usable on the web.

## What it is

- **Admin = Web (laptop/desktop):** full admin dashboard with everything at a glance — all volunteers, teams, tasks, scores, faculty assignments — plus management actions, export and reset.
- **Volunteers = Mobile app:** after a volunteer logs in, they get a simple phone home screen — my assigned tasks (tap to update status), my team, my work area, schedule and event details. Big touch targets, nothing extra.
- **Logged out:** only the public event-details view is visible.
- **Login decides the experience:** Admin login opens the web admin dashboard; Volunteer login opens the mobile home.

## Install (mobile app)

This is a PWA — it installs like a real app, no app store needed:

- **Android (Chrome):** open the hosted site, tap **Install App** in the header (or Chrome menu → Install app / Add to Home Screen). It opens fullscreen standalone, with its own icon and splash screen.
- **iPhone / iPad (Safari):** tap **Share → Add to Home Screen**. (iOS has no install prompt, so the app shows these instructions instead.)
- **Desktop (Chrome/Edge):** the install icon in the address bar installs it as a desktop app.
- Requires HTTPS hosting — GitHub Pages provides this. It will **not** install from a plain `file://` open or plain `http://localhost` in some browsers; serve over HTTPS (or `http://localhost` for local testing).

## Run it

### Option A — GitHub Pages (recommended, free hosting)
1. Push this folder to a GitHub repo.
2. Repo → Settings → Pages → deploy from the `main` branch (root folder).
3. Open the `https://<your-username>.github.io/<repo>/` link on a phone and install it.

### Option B — Local test
```bash
cd hackathon-manage-app
python3 -m http.server 8000
# open http://localhost:8000
```

## Login

| Role | Username | Password |
| --- | --- | --- |
| Admin | `admin` | the password you set on first run (see below) |
| Volunteer | your name (as saved by the admin) | your phone number (as saved by the admin) |

**First run — set the admin password:** the first time the app opens, there is no admin password. The login page shows a setup form instead: choose a password (at least 8 characters). It is stored only as a salted SHA-256 hash, never in plain text, and never shown anywhere. Change it later from the Admin page → Change admin password (or the button in the header).

**Volunteers:** if the admin has not saved a phone number for you yet, you cannot log in — ask the admin to add your phone number first. There is no default password. After 5 wrong login attempts, logins lock for 60 seconds.

**Do not reuse a real password here** — this is a college-event app with a local login, not a bank.

## Data & real-time sync (Firebase)

- **Firestore is the source of truth** once a user logs in: all data lives in one document — collection `app`, document `main` — in project **innoverse-2027** (Firestore production mode, asia-south1 Mumbai). A live listener keeps every logged-in device in sync: change a task on one phone and it updates on the admin's web dashboard and every other volunteer's phone.
- **localStorage stays as the offline cache/fallback:** every save writes the local cache immediately, so the app still works offline and syncs when back online. If Firebase is unreachable, the header shows **Sync: local only / Sync: unavailable** and nothing breaks.
- **Login is unchanged:** the same local login (admin with the password set on first run, volunteers by name + phone). After a successful local login, the app signs in to Firebase Auth **anonymously** so Firestore sync can work.
- **Wiring:** `firebase.js` (ES module, Firebase SDK v10 from the Google CDN) exposes `window.FirebaseSync`; `app.js` calls it from `ensureFirebaseSync()` after login. All data access still goes through `loadDB()` / `saveDB()` — `saveDB()` now also pushes to Firestore (debounced), and remote changes arrive through `applyRemoteData()`.

### ⚠️ Two console steps still needed — real-time sync does NOT work until both are done

1. **Enable Anonymous sign-in:** Firebase console → **Authentication → Sign-in method → Anonymous → Enable**. Until this is on, the app's anonymous sign-in fails and the header shows *Sync: unavailable*.
2. **Publish the rules:** Firebase console → **Firestore Database → Rules** → paste the contents of `firestore.rules` (in this folder) → **Publish**. Until this is done, Firestore denies reads/writes (*permission-denied*). **⚠️ The rules file changed in the 9 Dec security audit (v2) — if the old version was already published, re-publish this file.**

How to check it works: log in on two devices, change a task on one — it should update on the other within a second, and the header should say **Sync: live**.

## Security notes (audit, 9 Dec 2026)

- **Admin password:** stored only as a salted SHA-256 hash (see `hashPassword` in `app.js`); no password is ever displayed in the app. First run forces the admin to set one.
- **User content is escaped** before it is rendered (`esc()` in `app.js`), and everything read from localStorage or Firestore is deep-validated (`sanitizeDB()`): ids must match a safe charset, enums and score ranges are enforced, strings are length-capped. This stops a malicious shared document from injecting accounts or script code into another device's page.
- **Admin-only actions re-check the role inside the handler** (hiding a button is not a boundary). Volunteers can only edit their own record and their own assigned tasks, and cannot change their team or role.
- **Firestore rules** (`firestore.rules`) allow only signed-in users to read the one shared document, and check the document shape on every write (version 1, right types, size caps). Nothing else is readable or writable, and the document cannot be deleted.
- **Known limit — read this:** anonymous sign-in proves "someone opened the app", not *who* they are. Anyone who opens the app gets an anonymous Firebase identity, so anyone could still write a *well-shaped* document to Firestore. The app defends itself by sanitising everything it reads, but it cannot tell a real volunteer's write from a stranger's. **The proper fix is one Firebase Auth account per person (admin + each volunteer), with rules that only let each person write their own data.** That is a bigger change and needs a decision — see the audit report. Until then, treat the shared document as semi-trusted and keep the admin password private.
- **Firebase web apiKey in `firebase.js` is public client config by design** (Google's own docs) — the protection is the rules + auth, not the key.
- **Export** (Admin page) downloads all data as JSON, including the admin password *hash* — keep the exported file private.
- **Export** (Admin page) downloads all data as JSON. **Reset** restores the fresh starting state (and pushes it to Firestore too).

## Features

- Dashboard with countdown to 22 Jan 2027 and key numbers (volunteers, 40 teams, 20 AgriTech / 20 HealthTech, tasks, Rs 70,000 prize pool)
- Volunteer management (add / edit / delete / search / filter by team, role, status)
- 1 faculty member per work area (11 work areas), with Faculty Assignments table
- Core teams with sizes, task manager with progress bars, 40-team tracker, 10 problem-statement slots (2 tracks × 5), judges (10 alumni + 3 main), score sheets (Aptitude /50, Presentation /100) with auto Top 3 ranking, schedule, event details, admin overview page
- Works offline after first load (service worker caches the app shell)

## Event facts (built into the app)

22–23 Jan 2027 (Fri–Sat), 36 hours, YMIM Karad. Registration opens 25 Dec 2026, fee Rs 1,200/team. Screening PPT deadline 12 Jan 2027; final 40 teams announced 14 Jan 2027. Tracks: AgriTech (20 teams, 5 problems) and HealthTech (20 teams, 5 problems); 4 teams per problem; statements revealed on event day. Flow: top 5 per track → 10 teams → Aptitude (50 marks) → Top 3 → Implementation Presentation (3 main judges). Prizes Rs 70,000 (40,000 / 20,000 / 10,000). Faculty Coordinator: Hanmant Namdeo Renushe Sir. Director: Prof. Dr. Ajim Shaikh. Funding: college provides, no sponsorship.

## Files

| File | What it is |
| --- | --- |
| `index.html` | App shell — all views (public, login, dashboard, volunteer home, volunteers, teams, tasks, participating teams, problems, judging, schedule, event, admin) |
| `styles.css` | Dark navy + cyan/violet theme, mobile-first + wide admin layout |
| `app.js` | All app logic, data layer, login/roles, install handling, Firebase sync hooks |
| `firebase.js` | Firebase SDK v10 wiring — config, anonymous auth, Firestore live sync (`window.FirebaseSync`) |
| `firestore.rules` | Firestore security rules — publish in the console (Firestore → Rules) |
| `manifest.json` | PWA manifest (standalone, icons, categories) |
| `service-worker.js` | Offline caching of the app shell |
| `icon.png` / `icon-192.png` / `icon-512.png` / `icon-512-maskable.png` | App icons from the Innoverse 2027 logo |
