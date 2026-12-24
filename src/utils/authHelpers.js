// authHelpers.js
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const redis = require('../config/redis');

const ACCESS_TTL_SEC = 15 * 60;           // 15 minutes
const REFRESH_TTL_SEC = 7 * 24 * 60 * 60; // 7 days

function getCookieOptions(maxAgeMs, path = '/') {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path,
    maxAge: maxAgeMs,
  };
}

async function issueTokenPair(res, userId, familyId = crypto.randomUUID()) {
  const tokenId = crypto.randomUUID();

  const accessToken = jwt.sign(
    { userId },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: ACCESS_TTL_SEC }
  );

  const refreshToken = jwt.sign(
    { userId, tokenId, familyId },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: REFRESH_TTL_SEC }
  );

  await redis.setex(
    `refresh:${tokenId}`,
    REFRESH_TTL_SEC,
    JSON.stringify({ userId, familyId })
  );
  await redis.sadd(`family:${familyId}`, tokenId);
  await redis.expire(`family:${familyId}`, REFRESH_TTL_SEC);

  res.cookie('accessToken', accessToken, getCookieOptions(ACCESS_TTL_SEC * 1000, '/'));
  res.cookie('refreshToken', refreshToken, getCookieOptions(REFRESH_TTL_SEC * 1000, '/auth'));
}

// Deletes a single refresh token on normal rotation or logout
async function revokeSingleToken(tokenId, familyId) {
  await redis.del(`refresh:${tokenId}`);
  if (familyId) {
    await redis.srem(`family:${familyId}`, tokenId);
  }
}

// Wipes every refresh token in the session family if a burned token is replayed
async function revokeTokenFamily(familyId) {
  const tokenIds = await redis.smembers(`family:${familyId}`);
  if (tokenIds.length > 0) {
    const keys = tokenIds.map((id) => `refresh:${id}`);
    await redis.del(...keys);
  }
  await redis.del(`family:${familyId}`);
}

function clearAuthCookies(res) {
  res.clearCookie('accessToken', getCookieOptions(0, '/'));
  res.clearCookie('refreshToken', getCookieOptions(0, '/auth'));
}

module.exports = {
  issueTokenPair,
  revokeSingleToken,
  revokeTokenFamily,
  clearAuthCookies,
};