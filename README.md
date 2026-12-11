# CricketLive Pro — Full project source (starter release)

This package contains:
- Responsive private web dashboard
- Node.js REST API with SQLite database
- Password-hashed login and JWT sessions
- Roles: SUPER_ADMIN, TOURNAMENT_ADMIN, SCORER
- Multiple tournaments, T10/T20, teams, players, fixtures
- Ball-event scoring endpoint and match score summary
- Basic points table endpoint
- Android WebView wrapper source (not a compiled APK)

## Important: this is source code, not a deployed production service
The project cannot be fully online or produce a working installable APK until you provide/choose hosting and an HTTPS domain, set secure environment secrets, and build/sign the Android app. Do not publish with the default credentials or JWT secret.

## Run the web/backend locally
1. Install Node.js 20+.
2. Open a terminal in `server/`.
3. Run `npm install`.
4. Set environment variables:
   - `JWT_SECRET` = a long random secret
   - `ADMIN_PASSWORD` = a strong first admin password
   - optional `PORT=3000`, `DB_FILE=./cricketlivepro.sqlite`
5. Run `npm start`.
6. Open `http://localhost:3000`.
7. Sign in with username `admin` and the `ADMIN_PASSWORD` value you set.

If ADMIN_PASSWORD is not set, the development-only initial password is `ChangeMe123!`. Change it before any use. For deployment, set NODE_ENV=production and set JWT_SECRET.

## Android app
Open the `android/` folder in Android Studio. In `MainActivity.java`, replace the placeholder HTTPS URL with your deployed server URL. Build a signed release APK from Android Studio. The Android folder is a wrapper source; no APK has been compiled or signed here.

## Current prototype limitations / production hardening still required
- Scoring records ball events and updates innings totals, but full cricket rules (wide/no-ball, strike rotation, over changes, batter/bowler figures, innings transitions, DLS, super over) need completion and testing.
- Points table is a basic win-count scaffold; tie/no-result/net run rate and group stages need implementation.
- Tournament-level authorization should be tightened on every write endpoint before public deployment.
- Add rate limiting, HTTPS reverse proxy, secure secret storage, database backups, audit logs, CSRF/CORS origin restrictions, password reset and account lockout.
- Real-time push updates are not implemented yet; clients can refresh/poll.
- Team deletion and tournament deletion should use carefully designed cascading/confirmation logic.
- This package is a functional development scaffold, not a certified production-ready sports scoring platform.

## API quick map
- POST `/api/login`
- GET `/api/tournaments`, POST `/api/tournaments`
- GET/POST `/api/teams`
- GET/POST `/api/players`
- GET/POST `/api/matches`
- POST `/api/matches/:id/deliveries`
- POST `/api/matches/:id/status`
- GET `/api/points/:tournamentId`
- GET/POST `/api/users` (Super Admin only)
