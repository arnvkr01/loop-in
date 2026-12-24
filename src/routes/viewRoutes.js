const express = require('express');
const db = require('../config/db');
const { requireAuth, optionalAuth } = require('../middleware/auth');

const router = express.Router();

function encodeCursor(createdAt, id) {
  const iso = createdAt instanceof Date ? createdAt.toISOString() : createdAt;
  return Buffer.from(JSON.stringify({ createdAt: iso, id })).toString('base64url');
}

// Home -> Feed
router.get('/', (_req, res) => {
  return res.redirect('/feed');
});

// Login Page
router.get('/login', optionalAuth, (req, res) => {
  if (req.user) {
    return res.redirect('/feed');
  }
  return res.render('login', { user: null });
});

// Register Page
router.get('/register', optionalAuth, (req, res) => {
  if (req.user) {
    return res.redirect('/feed');
  }
  return res.render('register', { user: null });
});

// Feed Page (All Posts & Following Tabs)
router.get('/feed', optionalAuth, async (req, res, next) => {
  try {
    const activeTab = req.query.tab === 'following' ? 'following' : 'all';
    const viewerId = req.user ? req.user.id : null;
    const limit = 10;
    const fetchLimit = limit + 1;

    if (activeTab === 'following' && !viewerId) {
      return res.redirect('/login');
    }

    let sql;
    let params;

    if (activeTab === 'following') {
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
          TRUE AS is_following,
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
    } else if (viewerId) {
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
            SELECT 1 FROM follows f
            WHERE f.follower_id = $1 AND f.following_id = u.id
          ) AS is_following,
          EXISTS (
            SELECT 1 FROM post_likes pl
            WHERE pl.post_id = p.id AND pl.user_id = $1
          ) AS liked_by_me
        FROM posts p
        JOIN users u ON u.id = p.user_id
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $2;
      `;
      params = [viewerId, fetchLimit];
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
          FALSE AS is_following,
          FALSE AS liked_by_me
        FROM posts p
        JOIN users u ON u.id = p.user_id
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT $1;
      `;
      params = [fetchLimit];
    }

    const { rows } = await db.query(sql, params);
    const hasMore = rows.length > limit;
    const posts = hasMore ? rows.slice(0, limit) : rows;
    const lastItem = posts[posts.length - 1];
    const nextCursor =
      hasMore && lastItem ? encodeCursor(lastItem.created_at, lastItem.id) : null;

    let currentUser = null;
    if (viewerId) {
      const { rows: userRows } = await db.query(
        'SELECT id, username, email, display_name, bio, avatar_url FROM users WHERE id = $1',
        [viewerId]
      );
      currentUser = userRows[0] || req.user;
    }

    return res.render('feed', {
      user: currentUser,
      posts,
      activeTab,
      nextCursor,
    });
  } catch (err) {
    return next(err);
  }
});

// Logged-in User's Own Profile Page
router.get('/profile', requireAuth, async (req, res, next) => {
  try {
    const userId = req.user.id;

    const { rows: userRows } = await db.query(
      'SELECT id, username, email, display_name, bio, avatar_url, created_at FROM users WHERE id = $1',
      [userId]
    );
    if (!userRows[0]) {
      return res.redirect('/login');
    }

    const { rows: posts } = await db.query(
      `SELECT
         p.id,
         p.user_id,
         p.content,
         p.image_url,
         p.like_count,
         p.comment_count,
         p.created_at,
         EXISTS (
           SELECT 1 FROM post_likes pl
           WHERE pl.post_id = p.id AND pl.user_id = $1
         ) AS liked_by_me
       FROM posts p
       WHERE p.user_id = $1
       ORDER BY p.created_at DESC`,
      [userId]
    );

    return res.render('profile', {
      user: userRows[0],
      posts,
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;