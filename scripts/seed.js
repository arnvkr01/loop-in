require('dotenv').config();
const bcrypt = require('bcrypt');
const pool = require('../src/config/db');

async function seed() {
  const hash = await bcrypt.hash('password123', 10);

  const users = [
    ['demo_arnav', 'arnav@example.com', 'Arnav Kumar', 'Building backend systems & lifting weights.'],
    ['demo_maya', 'maya@example.com', 'Maya Nair', 'Coffee, SQL queries, and weekend runs.'],
  ];

  const userIds = [];
  for (const [username, email, displayName, bio] of users) {
    const { rows } = await pool.query(
      `INSERT INTO users (username, email, password_hash, display_name, bio)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (username) DO UPDATE SET bio = EXCLUDED.bio
       RETURNING id`,
      [username, email, hash, displayName, bio]
    );
    userIds.push(rows[0].id);
  }

  await pool.query(
    `INSERT INTO posts (user_id, content) VALUES
     ($1, 'Shipped JWT refresh-token rotation + Redis caching on loop''in today.'),
     ($2, 'Dark mode toggle is live. Drop your thoughts below!')
     ON CONFLICT DO NOTHING`,
    [userIds[0], userIds[1]]
  );

  console.log('Seed complete. Demo login: arnav@example.com / password123');
  process.exit(0);
}

seed().catch((err) => {
  console.error(err);
  process.exit(1);
});