INSERT INTO users (login, salt, password_hash) VALUES ($1,$2,$3)
ON CONFLICT (login) DO NOTHING RETURNING id;
