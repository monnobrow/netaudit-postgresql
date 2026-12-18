BEGIN;
LOCK TABLE users, devices, audit_records IN ACCESS EXCLUSIVE MODE;
ALTER TABLE users DROP CONSTRAINT users_id_check,
    ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;
SELECT setval('users_id_seq', 1, EXISTS (SELECT FROM users));
-- Без прежнего владельца внешние ключи остановят перенос бесхозных данных.
ALTER TABLE devices DROP CONSTRAINT devices_name_key,
    ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1 REFERENCES users(id),
    ADD UNIQUE (user_id, name), ADD UNIQUE (user_id, id);
ALTER TABLE devices ALTER COLUMN user_id DROP DEFAULT;
ALTER TABLE audit_records DROP CONSTRAINT audit_records_device_id_fkey,
    DROP CONSTRAINT audit_records_correlated_id_fkey,
    ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1 REFERENCES users(id),
    ADD UNIQUE (user_id, id),
    ADD FOREIGN KEY (user_id, device_id) REFERENCES devices(user_id, id),
    ADD FOREIGN KEY (user_id, correlated_id) REFERENCES audit_records(user_id, id);
ALTER TABLE audit_records ALTER COLUMN user_id DROP DEFAULT;

COMMIT;
