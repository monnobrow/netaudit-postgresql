SELECT id, salt, password_hash FROM users
WHERE login = $1;
