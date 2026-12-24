const { createClient } = require('redis');

const redisClient = createClient({
  url: process.env.REDIS_URL || 'redis://localhost:6379',
});

redisClient.on('error', (err) => {
  console.warn('Redis error:', err.message);
});

async function connectRedis() {
  if (!redisClient.isOpen) {
    await redisClient.connect().catch((err) => {
      console.warn('Redis connection skipped:', err.message);
    });
  }
}

async function invalidateFeedCache() {
  try {
    if (redisClient.isOpen) {
      await redisClient.del('feed:public:all');
    }
  } catch (_) {
    // Ignore cache clear failures
  }
}

module.exports = { redisClient, connectRedis, invalidateFeedCache };