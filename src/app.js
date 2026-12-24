const express = require('express');
const path = require('path');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const { uploadBufferToCloudinary } = require('./config/cloudinary');

const db = require('./config/db');
const redis = require('./config/redis');
const upload = require('./middleware/upload');
const { requireAuth, optionalAuth } = require('./middleware/auth');
const { rateLimit } = require('./middleware/rateLimiter');
const {
  getCachedPublicFeed,
  setCachedPublicFeed,
  invalidatePublicFeedCache,
} = require('./utils/cacheHelpers');
const {
  issueTokenPair,
  revokeSingleToken,
  revokeTokenFamily,
  clearAuthCookies,
} = require('./utils/authHelpers');
const viewRoutes = require('./routes/viewRoutes');

const app = express();
const SALT_ROUNDS = 12;

const googleClient = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

// ---------------------------------------------------------------------------
// View Engine & Core Middleware
// ---------------------------------------------------------------------------
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, '../public')));

// ---------------------------------------------------------------------------
// Rate Limiters (Redis Fixed-Window)
// ---------------------------------------------------------------------------
const authLimiter = rateLimit({
  prefix: 'auth',
  windowSeconds: 60,
  maxRequests: 10,
});

const writeLimiter = rateLimit({
  prefix: 'write',
  windowSeconds: 60,
  maxRequests: 20,
});

// ---------------------------------------------------------------------------
// Cursor Helpers (Composite keyset pagination: created_at + id)
// ---------------------------------------------------------------------------
function encodeCursor(createdAt, id) {
  const iso = createdAt instanceof Date ? createdAt.toISOString() : createdAt;
  return Buffer.from(JSON.stringify({ createdAt: iso, id })).toString('base64url');
}

function decodeCursor(cursorStr) {
  try {
    const raw = Buffer.from(cursorStr, 'base64url').toString('utf8');
    const parsed = JSON.parse(raw);
    if (!parsed.createdAt || !parsed.id) return null;
    return { createdAt: parsed.createdAt, id: parsed.id };
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Health Check
// ---------------------------------------------------------------------------
app.get('/health', async (req, res, next) => {
  try {
    await db.query('SELECT 1');
    await redis.ping();
    return res.json({ status: 'ok', postgres: 'connected', redis: 'connected' });
  } catch (err) {
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// Auth Routes
// ---------------------------------------------------------------------------
app.post('/auth/register', authLimiter, async (req, res, next) => {
  try {
    const username = req.body.username?.trim();
    const email = req.body.email?.trim().toLowerCase();
    const password = req.body.password;

    if (!username || !email || !password) {
      return res
        .status(400)
        .json({ error: 'Username, email, and password are required' });
    }
    if (username.length < 3 || username.length > 30) {
      return res
        .status(400)
        .json({ error: 'Username must be between 3 and 30 characters' });
    }
    if (password.length < 8) {
      return res
        .status(400)
        .json({ error: 'Password must be at least 8 characters' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const { rows } = await db.query(
      `INSERT INTO users (username, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, email, created_at`,
      [username, email, passwordHash]
    );

    const user = rows[0];
    await issueTokenPair(res, user.id);

    return res.status(201).json({ user });
  } catch (err) {
    if (err.code === '23505') {
      return res
        .status(409)
        .json({ error: 'Username or email already exists' });
    }
    return next(err);
  }
});

app.post('/auth/login', authLimiter, async (req, res, next) => {
  try {
    const email = req.body.email?.trim().toLowerCase();
    const password = req.body.password;

    if (!email || !password) {
      return res
        .status(400)
        .json({ error: 'Email and password are required' });
    }

    const { rows } = await db.query(
      'SELECT id, username, email, password_hash FROM users WHERE email = $1',
      [email]
    );
    const user = rows[0];

    // Constant-time fallback hash prevents user-enumeration timing leaks
    const dummyHash =
      '$2b$12$CwTycUXWue0Thq9StjUM0uJ8.j6r7sP8b6Q4c5Y1a2b3c4d5e6f7g';
    const passwordValid = await bcrypt.compare(
      password,
      user && user.password_hash ? user.password_hash : dummyHash
    );

    if (!user || !user.password_hash || !passwordValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    await issueTokenPair(res, user.id);

    return res.json({
      user: { id: user.id, username: user.username, email: user.email },
    });
  } catch (err) {
    return next(err);
  }
});

// Google OAuth Routes
app.get('/auth/google', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');

  res.cookie('oauth_state', state, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 10 * 60 * 1000, // 10 minutes
  });

  const url = googleClient.generateAuthUrl({
    access_type: 'online',
    scope: ['openid', 'email', 'profile'],
    state,
  });

  return res.redirect(url);
});

app.get('/auth/google/callback', async (req, res, next) => {
  try {
    const { code, state } = req.query;
    const savedState = req.cookies?.oauth_state;
    res.clearCookie('oauth_state');

    if (!code || !state || state !== savedState) {
      return res.redirect('/login');
    }

    const { tokens } = await googleClient.getToken(code);
    const ticket = await googleClient.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();

    const googleId = payload.sub;
    const email = payload.email.toLowerCase();

    const { rows: existing } = await db.query(
      'SELECT id, google_id FROM users WHERE google_id = $1 OR email = $2 LIMIT 1',
      [googleId, email]
    );

    let userId;

    if (existing[0]) {
      userId = existing[0].id;
      if (!existing[0].google_id) {
        await db.query('UPDATE users SET google_id = $1 WHERE id = $2', [
          googleId,
          userId,
        ]);
      }
    } else {
      const base =
        email
          .split('@')[0]
          .replace(/[^a-zA-Z0-9_]/g, '')
          .slice(0, 22) || 'user';
      const suffix = crypto.randomBytes(2).toString('hex');
      const username = `${base}_${suffix}`;

      const { rows: created } = await db.query(
        `INSERT INTO users (username, email, google_id, password_hash)
         VALUES ($1, $2, $3, NULL)
         RETURNING id`,
        [username, email, googleId]
      );
      userId = created[0].id;
    }

    await issueTokenPair(res, userId);
    return res.redirect('/feed');
  } catch (err) {
    return next(err);
  }
});

app.post('/auth/refresh', async (req, res, next) => {
  try {
    const token = req.cookies?.refreshToken;
    if (!token) {
      return res.status(401).json({ error: 'Refresh token missing' });
    }

    let payload;
    try {
      payload = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
    } catch (err) {
      clearAuthCookies(res);
      return res
        .status(401)
        .json({ error: 'Invalid or expired refresh token' });
    }

    const { userId, tokenId, familyId } = payload;
    const storedSession = await redis.get(`refresh:${tokenId}`);

    if (!storedSession) {
      await revokeTokenFamily(familyId);
      clearAuthCookies(res);
      return res.status(401).json({
        error: 'Refresh token reuse detected. Entire session revoked.',
      });
    }

    await revokeSingleToken(tokenId, familyId);
    await issueTokenPair(res, userId, familyId);

    return res.json({ message: 'Tokens rotated' });
  } catch (err) {
    return next(err);
  }
});

app.post('/auth/logout', async (req, res, next) => {
  try {
    const token = req.cookies?.refreshToken;
    if (token) {
      try {
        const { tokenId, familyId } = jwt.verify(
          token,
          process.env.JWT_REFRESH_SECRET
        );
        await revokeSingleToken(tokenId, familyId);
      } catch (_) {
        // Still clear cookies even if the refresh token was already expired
      }
    }

    clearAuthCookies(res);
    return res.redirect('/feed');
  } catch (err) {
    return next(err);
  }
});

app.get('/auth/me', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await db.query(
      'SELECT id, username, email, display_name, bio, avatar_url, created_at FROM users WHERE id = $1',
      [req.user.id]
    );
    if (!rows[0]) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.json({ user: rows[0] });
  } catch (err) {
    return next(err);
  }
});

app.delete('/auth/me', requireAuth, async (req, res, next) => {
  try {
    const userId = req.user.id;
    const refreshToken = req.cookies?.refreshToken;

    // 1. Delete the user (cascades to posts, comments, likes, and follows)
    const { rows } = await db.query(
      'DELETE FROM users WHERE id = $1 RETURNING id',
      [userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    // 2. Revoke the active Redis refresh token family if present
    if (refreshToken) {
      try {
        const { tokenId, familyId } = jwt.verify(
          refreshToken,
          process.env.JWT_REFRESH_SECRET
        );
        if (familyId) {
          await revokeTokenFamily(familyId);
        } else if (tokenId) {
          await revokeSingleToken(tokenId, familyId);
        }
      } catch (_) {
        // Token may already be expired; still continue cleanup
      }
    }

    // 3. Clear cached public feed (since this user's posts/likes were deleted)
    await invalidatePublicFeedCache();

    // 4. Clear auth cookies
    clearAuthCookies(res);

    return res.json({ deleted: true });
  } catch (err) {
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// Posts & Feed Routes (Cache-Aside on Page 1 + Keyset Cursor Pagination)
// ---------------------------------------------------------------------------
app.get('/posts', optionalAuth, async (req, res, next) => {
  try {
    const rawLimit = parseInt(req.query.limit, 10);
    const limit = Number.isFinite(rawLimit)
      ? Math.min(Math.max(rawLimit, 1), 50)
      : 10;
    const viewerId = req.user ? req.user.id : null;

    let cursor = null;
    if (req.query.cursor) {
      cursor = decodeCursor(req.query.cursor);
      if (!cursor) {
        return res.status(400).json({ error: 'Invalid cursor' });
      }
    }

    async function attachLikedByMe(posts) {
      if (!viewerId || posts.length === 0) {
        return posts.map((p) => ({ ...p, liked_by_me: false }));
      }
      const postIds = posts.map((p) => p.id);
      const { rows: likedRows } = await db.query(
        `SELECT post_id FROM post_likes
         WHERE user_id = $1 AND post_id = ANY($2::uuid[])`,
        [viewerId, postIds]
      );
      const likedSet = new Set(likedRows.map((r) => r.post_id));
      return posts.map((p) => ({ ...p, liked_by_me: likedSet.has(p.id) }));
    }

    if (!cursor) {
      const cached = await getCachedPublicFeed(limit);
      if (cached) {
        res.setHeader('X-Cache', 'HIT');
        const postsWithLikes = await attachLikedByMe(cached.posts);
        return res.json({
          posts: postsWithLikes,
          nextCursor: cached.nextCursor,
          hasMore: cached.hasMore,
        });
      }
    }

    res.setHeader('X-Cache', 'MISS');
    const fetchLimit = limit + 1;
    let sql;
    let params;

    if (cursor) {
      sql = `
        SELECT
          p.id,
          p.content,
          p.image_url,
          p.like_count,
          p.comment_count,
          p.created_at,
          u.id AS author_id,
          u.username AS author_username
        FROM posts p
        JOIN users u ON u.id = p.user_id
        WHERE (p.created_at, p.id) < ($1::timestamptz, $2::uuid)
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $3;
      `;
      params = [cursor.createdAt, cursor.id, fetchLimit];
    } else {
      sql = `
        SELECT
          p.id,
          p.content,
          p.image_url,
          p.like_count,
          p.comment_count,
          p.created_at,
          u.id AS author_id,
          u.username AS author_username
        FROM posts p
        JOIN users u ON u.id = p.user_id
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $1;
      `;
      params = [fetchLimit];
    }

    const { rows } = await db.query(sql, params);

    const hasMore = rows.length > limit;
    const baseItems = hasMore ? rows.slice(0, limit) : rows;
    const lastItem = baseItems[baseItems.length - 1];
    const nextCursor =
      hasMore && lastItem ? encodeCursor(lastItem.created_at, lastItem.id) : null;

    if (!cursor) {
      await setCachedPublicFeed(limit, {
        posts: baseItems,
        nextCursor,
        hasMore,
      });
    }

    const postsWithLikes = await attachLikedByMe(baseItems);

    return res.json({
      posts: postsWithLikes,
      nextCursor,
      hasMore,
    });
  } catch (err) {
    return next(err);
  }
});

app.post(
  '/posts',
  requireAuth,
  writeLimiter,
  upload.single('image'),
  async (req, res, next) => {
    try {
      const content = req.body?.content?.trim();
      if (!content) {
        return res.status(400).json({ error: 'Post content is required' });
      }
      if (content.length > 500) {
        return res
          .status(400)
          .json({ error: 'Post content cannot exceed 500 characters' });
      }

      let imageUrl = null;
if (req.file) {
  const result = await uploadBufferToCloudinary(req.file.buffer);
  imageUrl = result.secure_url;
}

      const { rows } = await db.query(
        `WITH inserted AS (
           INSERT INTO posts (user_id, content, image_url)
           VALUES ($1, $2, $3)
           RETURNING id, user_id, content, image_url, like_count, comment_count, created_at
         )
         SELECT
           i.id,
           i.content,
           i.image_url,
           i.like_count,
           i.comment_count,
           i.created_at,
           u.id AS author_id,
           u.username AS author_username
         FROM inserted i
         JOIN users u ON u.id = i.user_id`,
        [req.user.id, content, imageUrl]
      );

      await invalidatePublicFeedCache();

      return res.status(201).json({ post: rows[0] });
    } catch (err) {
      return next(err);
    }
  }
);

app.put('/posts/:id', requireAuth, writeLimiter, async (req, res, next) => {
  try {
    const postId = req.params.id;
    const userId = req.user.id;
    const content = req.body.content?.trim();

    if (!content) {
      return res.status(400).json({ error: 'Post content is required' });
    }
    if (content.length > 500) {
      return res
        .status(400)
        .json({ error: 'Post content cannot exceed 500 characters' });
    }

    const { rows } = await db.query(
      `UPDATE posts
       SET content = $1
       WHERE id = $2 AND user_id = $3
       RETURNING id, content, image_url, like_count, comment_count, created_at`,
      [content, postId, userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Post not found or unauthorized' });
    }

    await invalidatePublicFeedCache();

    return res.json({ post: rows[0] });
  } catch (err) {
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid post ID format' });
    }
    return next(err);
  }
});

app.delete('/posts/:id', requireAuth, async (req, res, next) => {
  try {
    const postId = req.params.id;
    const userId = req.user.id;

    const { rows } = await db.query(
      `DELETE FROM posts
       WHERE id = $1 AND user_id = $2
       RETURNING id`,
      [postId, userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Post not found or unauthorized' });
    }

    await invalidatePublicFeedCache();

    return res.json({ deleted: true, postId });
  } catch (err) {
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid post ID format' });
    }
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// Likes Routes (Transactional + Idempotent + Cache Invalidation)
// ---------------------------------------------------------------------------
app.post('/posts/:id/like', requireAuth, async (req, res, next) => {
  const postId = req.params.id;
  const userId = req.user.id;
  const client = await db.connect();

  try {
    await client.query('BEGIN');

    const postCheck = await client.query(
      'SELECT id, like_count FROM posts WHERE id = $1 FOR UPDATE',
      [postId]
    );
    if (!postCheck.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Post not found' });
    }

    const insertRes = await client.query(
      `INSERT INTO post_likes (user_id, post_id)
       VALUES ($1, $2)
       ON CONFLICT (user_id, post_id) DO NOTHING
       RETURNING post_id`,
      [userId, postId]
    );

    let likeCount = postCheck.rows[0].like_count;

    if (insertRes.rowCount === 1) {
      const updateRes = await client.query(
        `UPDATE posts
         SET like_count = like_count + 1
         WHERE id = $1
         RETURNING like_count`,
        [postId]
      );
      likeCount = updateRes.rows[0].like_count;
    }

    await client.query('COMMIT');

    if (insertRes.rowCount === 1) {
      await invalidatePublicFeedCache();
    }

    return res.json({ postId, liked: true, likeCount });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid post ID format' });
    }
    return next(err);
  } finally {
    client.release();
  }
});

app.delete('/posts/:id/like', requireAuth, async (req, res, next) => {
  const postId = req.params.id;
  const userId = req.user.id;
  const client = await db.connect();

  try {
    await client.query('BEGIN');

    const postCheck = await client.query(
      'SELECT id, like_count FROM posts WHERE id = $1 FOR UPDATE',
      [postId]
    );
    if (!postCheck.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Post not found' });
    }

    const deleteRes = await client.query(
      `DELETE FROM post_likes
       WHERE user_id = $1 AND post_id = $2
       RETURNING post_id`,
      [userId, postId]
    );

    let likeCount = postCheck.rows[0].like_count;

    if (deleteRes.rowCount === 1) {
      const updateRes = await client.query(
        `UPDATE posts
         SET like_count = GREATEST(like_count - 1, 0)
         WHERE id = $1
         RETURNING like_count`,
        [postId]
      );
      likeCount = updateRes.rows[0].like_count;
    }

    await client.query('COMMIT');

    if (deleteRes.rowCount === 1) {
      await invalidatePublicFeedCache();
    }

    return res.json({ postId, liked: false, likeCount });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid post ID format' });
    }
    return next(err);
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// Comments Routes (Transactional Counter + Cursor Pagination + Cache Invalidation)
// ---------------------------------------------------------------------------
app.post(
  '/posts/:id/comments',
  requireAuth,
  writeLimiter,
  async (req, res, next) => {
    const postId = req.params.id;
    const userId = req.user.id;
    const content = req.body.content?.trim();

    if (!content) {
      return res.status(400).json({ error: 'Comment content is required' });
    }
    if (content.length > 300) {
      return res
        .status(400)
        .json({ error: 'Comment cannot exceed 300 characters' });
    }

    const client = await db.connect();

    try {
      await client.query('BEGIN');

      const postCheck = await client.query(
        'SELECT id FROM posts WHERE id = $1 FOR UPDATE',
        [postId]
      );
      if (!postCheck.rows[0]) {
        await client.query('ROLLBACK');
        return res.status(404).json({ error: 'Post not found' });
      }

      const insertRes = await client.query(
        `WITH inserted AS (
           INSERT INTO comments (post_id, user_id, content)
           VALUES ($1, $2, $3)
           RETURNING id, post_id, user_id, content, created_at
         )
         SELECT
           i.id,
           i.post_id,
           i.user_id,
           i.content,
           i.created_at,
           u.id AS author_id,
           u.username AS author_username
         FROM inserted i
         JOIN users u ON u.id = i.user_id`,
        [postId, userId, content]
      );

      const updateRes = await client.query(
        `UPDATE posts
         SET comment_count = comment_count + 1
         WHERE id = $1
         RETURNING comment_count`,
        [postId]
      );

      await client.query('COMMIT');
      await invalidatePublicFeedCache();

      return res.status(201).json({
        comment: insertRes.rows[0],
        commentCount: updateRes.rows[0].comment_count,
      });
    } catch (err) {
      await client.query('ROLLBACK');
      if (err.code === '22P02') {
        return res.status(400).json({ error: 'Invalid post ID format' });
      }
      return next(err);
    } finally {
      client.release();
    }
  }
);

app.get('/posts/:id/comments', async (req, res, next) => {
  try {
    const postId = req.params.id;
    const rawLimit = parseInt(req.query.limit, 10);
    const limit = Number.isFinite(rawLimit)
      ? Math.min(Math.max(rawLimit, 1), 50)
      : 20;

    let cursor = null;
    if (req.query.cursor) {
      cursor = decodeCursor(req.query.cursor);
      if (!cursor) {
        return res.status(400).json({ error: 'Invalid cursor' });
      }
    }

    const fetchLimit = limit + 1;
    let sql;
    let params;

    if (cursor) {
      sql = `
        SELECT
          c.id,
          c.post_id,
          c.content,
          c.created_at,
          u.id AS author_id,
          u.username AS author_username
        FROM comments c
        JOIN users u ON u.id = c.user_id
        WHERE c.post_id = $1
          AND (c.created_at, c.id) > ($2::timestamptz, $3::uuid)
        ORDER BY c.created_at ASC, c.id ASC
        LIMIT $4;
      `;
      params = [postId, cursor.createdAt, cursor.id, fetchLimit];
    } else {
      sql = `
        SELECT
          c.id,
          c.post_id,
          c.content,
          c.created_at,
          u.id AS author_id,
          u.username AS author_username
        FROM comments c
        JOIN users u ON u.id = c.user_id
        WHERE c.post_id = $1
        ORDER BY c.created_at ASC, c.id ASC
        LIMIT $2;
      `;
      params = [postId, fetchLimit];
    }

    const { rows } = await db.query(sql, params);

    const hasMore = rows.length > limit;
    const items = hasMore ? rows.slice(0, limit) : rows;
    const lastItem = items[items.length - 1];
    const nextCursor =
      hasMore && lastItem ? encodeCursor(lastItem.created_at, lastItem.id) : null;

    return res.json({
      comments: items,
      nextCursor,
      hasMore,
    });
  } catch (err) {
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid post ID format' });
    }
    return next(err);
  }
});

app.delete('/comments/:id', requireAuth, async (req, res, next) => {
  const commentId = req.params.id;
  const userId = req.user.id;
  const client = await db.connect();

  try {
    await client.query('BEGIN');

    const { rows } = await client.query(
      `DELETE FROM comments
       WHERE id = $1 AND user_id = $2
       RETURNING id, post_id`,
      [commentId, userId]
    );

    if (rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Comment not found or unauthorized' });
    }

    const postId = rows[0].post_id;
    const updateRes = await client.query(
      `UPDATE posts
       SET comment_count = GREATEST(comment_count - 1, 0)
       WHERE id = $1
       RETURNING comment_count`,
      [postId]
    );

    await client.query('COMMIT');
    await invalidatePublicFeedCache();

    return res.json({
      deleted: true,
      commentId,
      postId,
      commentCount: updateRes.rows[0]?.comment_count ?? 0,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid comment ID format' });
    }
    return next(err);
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// Follows & Personalized Following Feed Routes
// ---------------------------------------------------------------------------
app.post('/users/:id/follow', requireAuth, async (req, res, next) => {
  try {
    const targetUserId = req.params.id;
    const followerId = req.user.id;

    if (targetUserId === followerId) {
      return res.status(400).json({ error: 'You cannot follow yourself' });
    }

    const userCheck = await db.query('SELECT id FROM users WHERE id = $1', [
      targetUserId,
    ]);
    if (!userCheck.rows[0]) {
      return res.status(404).json({ error: 'User not found' });
    }

    await db.query(
      `INSERT INTO follows (follower_id, following_id)
       VALUES ($1, $2)
       ON CONFLICT (follower_id, following_id) DO NOTHING`,
      [followerId, targetUserId]
    );

    return res.json({ targetUserId, following: true });
  } catch (err) {
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid user ID format' });
    }
    return next(err);
  }
});

app.delete('/users/:id/follow', requireAuth, async (req, res, next) => {
  try {
    const targetUserId = req.params.id;
    const followerId = req.user.id;

    await db.query(
      `DELETE FROM follows
       WHERE follower_id = $1 AND following_id = $2`,
      [followerId, targetUserId]
    );

    return res.json({ targetUserId, following: false });
  } catch (err) {
    if (err.code === '22P02') {
      return res.status(400).json({ error: 'Invalid user ID format' });
    }
    return next(err);
  }
});

app.get('/feed/following', requireAuth, async (req, res, next) => {
  try {
    const viewerId = req.user.id;
    const rawLimit = parseInt(req.query.limit, 10);
    const limit = Number.isFinite(rawLimit)
      ? Math.min(Math.max(rawLimit, 1), 50)
      : 10;

    let cursor = null;
    if (req.query.cursor) {
      cursor = decodeCursor(req.query.cursor);
      if (!cursor) {
        return res.status(400).json({ error: 'Invalid cursor' });
      }
    }

    const fetchLimit = limit + 1;
    let sql;
    let params;

    if (cursor) {
      sql = `
        SELECT
          p.id,
          p.content,
          p.image_url,
          p.like_count,
          p.comment_count,
          p.created_at,
          u.id AS author_id,
          u.username AS author_username,
          EXISTS (
            SELECT 1 FROM post_likes pl
            WHERE pl.post_id = p.id AND pl.user_id = $1
          ) AS liked_by_me
        FROM posts p
        JOIN follows f ON f.following_id = p.user_id
        JOIN users u ON u.id = p.user_id
        WHERE f.follower_id = $1
          AND (p.created_at, p.id) < ($2::timestamptz, $3::uuid)
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $4;
      `;
      params = [viewerId, cursor.createdAt, cursor.id, fetchLimit];
    } else {
      sql = `
        SELECT
          p.id,
          p.content,
          p.image_url,
          p.like_count,
          p.comment_count,
          p.created_at,
          u.id AS author_id,
          u.username AS author_username,
          EXISTS (
            SELECT 1 FROM post_likes pl
            WHERE pl.post_id = p.id AND pl.user_id = $1
          ) AS liked_by_me
        FROM posts p
        JOIN follows f ON f.following_id = p.user_id
        JOIN users u ON u.id = p.user_id
        WHERE f.follower_id = $1
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $2;
      `;
      params = [viewerId, fetchLimit];
    }

    const { rows } = await db.query(sql, params);

    const hasMore = rows.length > limit;
    const items = hasMore ? rows.slice(0, limit) : rows;
    const lastItem = items[items.length - 1];
    const nextCursor =
      hasMore && lastItem ? encodeCursor(lastItem.created_at, lastItem.id) : null;

    return res.json({
      posts: items,
      nextCursor,
      hasMore,
    });
  } catch (err) {
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// Clickable User Profile View
// ---------------------------------------------------------------------------
app.get('/users/:username', optionalAuth, async (req, res, next) => {
  try {
    const { rows: users } = await db.query(
      `SELECT id, username, display_name, bio, avatar_url, created_at
       FROM users
       WHERE username = $1`,
      [req.params.username]
    );

    if (!users[0]) {
      return res
        .status(404)
        .render('error', { user: req.user || null, status: 404, message: 'User not found' });
    }

    const profileUser = users[0];
    const viewerId = req.user ? req.user.id : null;

    const { rows: posts } = await db.query(
      viewerId
        ? `SELECT
             p.id,
             p.user_id,
             p.content,
             p.image_url,
             p.like_count,
             p.comment_count,
             p.created_at,
             EXISTS (
               SELECT 1 FROM post_likes pl
               WHERE pl.post_id = p.id AND pl.user_id = $2
             ) AS liked_by_me
           FROM posts p
           WHERE p.user_id = $1
           ORDER BY p.created_at DESC`
        : `SELECT
             p.id,
             p.user_id,
             p.content,
             p.image_url,
             p.like_count,
             p.comment_count,
             p.created_at,
             FALSE AS liked_by_me
           FROM posts p
           WHERE p.user_id = $1
           ORDER BY p.created_at DESC`,
      viewerId ? [profileUser.id, viewerId] : [profileUser.id]
    );

    return res.render('user', {
      user: req.user || null,
      profileUser,
      posts,
    });
  } catch (err) {
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// EJS View Routes
// ---------------------------------------------------------------------------
app.use('/', viewRoutes);

// ---------------------------------------------------------------------------
// 404 & Global Error Handlers
// ---------------------------------------------------------------------------
app.use((req, res) => {
  if (req.accepts('html') && !req.xhr) {
    return res
      .status(404)
      .render('error', { user: req.user || null, status: 404, message: 'Page not found' });
  }
  return res.status(404).json({ error: 'Not found' });
});

app.use((err, req, res, _next) => {
  console.error('Unhandled error:', err);
  if (req.accepts('html') && !req.xhr && req.method === 'GET') {
    return res
      .status(500)
      .render('error', { user: req.user || null, status: 500, message: 'Something went wrong' });
  }
  return res.status(500).json({ error: 'Internal server error' });
});

module.exports = app;