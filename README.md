# loop'in

A full-stack social web application built with **Node.js, Express, PostgreSQL, Redis, EJS, and Docker**, featuring JWT refresh-token rotation, Google OAuth 2.0, Redis feed caching, keyset cursor pagination, image uploads, and a persistent light/dark mode UI.

## Features
- **Authentication & Security:** Email/password auth (`bcrypt`), JWT access + rotating refresh tokens with reuse detection (Redis-backed), Google OAuth 2.0, `helmet`, `httpOnly` cookies, and Redis fixed-window rate limiting on auth and write routes.
- **Posts & Media:** Create (with optional image uploads via `multer`), edit, and delete posts; transactional like/unlike counters; comments with transactional counts and owner delete.
- **Profiles & Feeds:** Public `/users/:username` profiles, private `/profile` page with account deletion, **All Posts** and **Following** feed tabs, and follow/unfollow syncing.
- **Performance:** Redis cache-aside on page 1 of the public feed with write invalidation, plus composite keyset cursor pagination (`created_at`, `id`) for feeds and comments.
- **UI/UX:** Server-rendered EJS views, AJAX interactions (likes, comments, follows, and pagination without full-page reloads), auto-resizing textareas, and a `localStorage` light/dark theme toggle.

## Tech Stack
- **Backend:** Node.js 22, Express, PostgreSQL 16, Redis 7
- **Auth & Security:** `jsonwebtoken`, `bcrypt`, `google-auth-library`, `helmet`, custom Redis rate limiter
- **Views & Uploads:** EJS, CSS variables, `multer`
- **Infra:** Docker

## Project Structure
```text
├── public/                 # Static CSS, logo, and local uploads
├── scripts/seed.js         # Optional demo data seeder
├── sql/                    # Database migrations
├── src/
│   ├── config/             # PostgreSQL pool & Redis client
│   ├── middleware/         # Auth, rate limiter, and Multer upload config
│   ├── routes/             # EJS view routes
│   ├── utils/              # Auth token & cache helpers
│   ├── views/              # EJS templates (feed, login, register, profile, user, error)
│   ├── app.js              # Express app & API routes
│   └── server.js           # HTTP server entrypoint
├── Dockerfile
└── .env.example
```

## Local Setup

### 1. Clone and install
```bash
git clone [https://github.com/arnvkr01/loop-in.git](https://github.com/arnvkr01/loop-in.git)
cd loop-in
npm install
```

### 2. Configure environment variables
Copy `.env.example` to `.env` and fill in your values:

```env
PORT=3000
NODE_ENV=development
DATABASE_URL=postgresql://loopin_user:your_password@localhost:5432/loopin_db
REDIS_URL=redis://localhost:6379
JWT_ACCESS_SECRET=change_me_access_secret
JWT_REFRESH_SECRET=change_me_refresh_secret
GOOGLE_CLIENT_ID=your_google_client_id
GOOGLE_CLIENT_SECRET=your_google_client_secret
GOOGLE_REDIRECT_URI=http://localhost:3000/auth/google/callback
```

### 3. Start PostgreSQL & Redis (Docker)
Make sure your `postgres:16-alpine` (`loopin-pg`) and `redis:7-alpine` (`loopin-redis`) containers are running, then apply the schema migration:

```bash
docker exec -i loopin-pg psql -U loopin_user -d loopin_db < sql/migration_add_profile_and_media.sql
```

### 4. Seed demo data (optional)
```bash
node scripts/seed.js
```
Demo login: `arnav@example.com` / `password123`

### 5. Run the app
```bash
npm run dev
```
Health check: `http://localhost:3000/health`

## Docker Build
```bash
docker build -t loopin .
docker run --env-file .env -p 3000:3000 loopin
```

> **Deployment note:** Most free-tier PaaS hosts use ephemeral filesystems, so files saved in `public/uploads/` typically reset on redeploy/restart. For persistent production media, swap local `multer` disk storage for object storage (e.g., Cloudinary or S3).
