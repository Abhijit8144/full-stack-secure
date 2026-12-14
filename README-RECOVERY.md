# SecureCode AI — recovered project

This archive was recovered from the ZIP you provided. The original ZIP was missing its central directory, but its file data could be recovered. The frontend's compiled production build is present; its original React/Vite source files are not included in the archive. The backend TypeScript source is present.

## Requirements
- Node.js 20 or newer
- MongoDB connection string (MongoDB Atlas or local MongoDB)

## 1. Configure backend
```bash
cd backend
npm install
```
Copy `.env.example` to `.env`, then fill in:
- `MONGODB_URI`: your MongoDB connection string
- `JWT_SECRET`: a random secret of at least 32 characters
- `AI_API_KEY`: optional; AI summaries and suggested fixes need a valid provider key

Do not share `.env` or upload it to GitHub.

## 2. Start backend
In `backend`:
```bash
npm run dev
```
Expected message: `SecureCode API listening on 5000`.
Check `http://localhost:5000/api/health`. The database field must say `connected`.

## 3. Start frontend
Open a second terminal from the `frontend` folder:
```bash
npx --yes serve dist -l 4173
```
Open `http://localhost:4173`.
The compiled frontend calls the API at `http://localhost:5000`; keep the backend running. CORS allows ports 5173 and 4173 by default.

## 4. Backend checks
```bash
cd backend
npm run typecheck
npm run build
```

## Important notes
- The app is not a literal network firewall and cannot guarantee that nobody can break an application. It includes application-layer request checks, rate limiting, Helmet headers, authentication, and code-pattern scanning. Keep dependencies updated and deploy behind a properly configured reverse proxy/WAF.
- AI review requires a valid `AI_API_KEY`; deterministic pattern scanning still works without it.
- The ZIP you originally supplied contained a populated `.env` with credentials. Those credentials have been excluded from this recovered archive. Rotate the MongoDB database password and AI provider key before using the project again, because the original archive exposed them.
- The frontend source directory was absent from the supplied archive. The production build has been preserved and its navigation animation enhanced, but the original React components cannot be edited without the missing source.
