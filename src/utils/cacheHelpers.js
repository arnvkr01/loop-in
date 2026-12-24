const redis = require('../config/redis');

const FEED_CACHE_TTL_SECONDS = 30;
const FEED_CACHE_PREFIX = 'cache:feed:public';

function getPublicFeedCacheKey(limit) {
  return `${FEED_CACHE_PREFIX}:limit:${limit}`;
}

async function getCachedPublicFeed(limit) {
  try {
    const raw = await redis.get(getPublicFeedCacheKey(limit));
    return raw ? JSON.parse(raw) : null;
  } catch (err) {
    console.error('Redis cache read error:', err);
    return null;
  }
}

async function setCachedPublicFeed(limit, payload) {
  try {
    await redis.set(
      getPublicFeedCacheKey(limit),
      JSON.stringify(payload),
      'EX',
      FEED_CACHE_TTL_SECONDS
    );
  } catch (err) {
    console.error('Redis cache write error:', err);
  }
}

async function invalidatePublicFeedCache() {
  try {
    // Delete all cached limit variants (e.g., limit:10, limit:20)
    const keys = await redis.keys(`${FEED_CACHE_PREFIX}:*`);
    if (keys.length > 0) {
      await redis.del(...keys);
    }
  } catch (err) {
    console.error('Redis cache invalidation error:', err);
  }
}

module.exports = {
  getCachedPublicFeed,
  setCachedPublicFeed,
  invalidatePublicFeedCache,
};