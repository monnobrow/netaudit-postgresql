BEGIN;

CREATE TABLE users (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login TEXT NOT NULL UNIQUE CHECK (login ~ '^[A-Za-z0-9_]{3,31}$'),
    salt TEXT NOT NULL CHECK (salt ~ '^[0-9a-f]{64}$'),
    password_hash TEXT NOT NULL CHECK (password_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE devices (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 31),
    UNIQUE (user_id, name),
    UNIQUE (user_id, id)
);

CREATE TABLE protocols (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE rules (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
);

CREATE TABLE audit_records (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    record_type INTEGER NOT NULL CHECK (record_type IN (1, 2)),
    occurred_at TIMESTAMP(0) NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    device_id INTEGER,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER NOT NULL CHECK (src_port BETWEEN 0 AND 65535),
    dst_port INTEGER NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
    protocol_id INTEGER REFERENCES protocols(id),
    rule_id INTEGER REFERENCES rules(id),
    parameter TEXT NOT NULL,
    value TEXT NOT NULL,
    threat_description TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
    correlated_id INTEGER,
    UNIQUE (user_id, id),
    FOREIGN KEY (user_id, device_id) REFERENCES devices(user_id, id),
    FOREIGN KEY (user_id, correlated_id) REFERENCES audit_records(user_id, id),
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO protocols (id, name) VALUES
    (1, 'ICMP'),
    (6, 'TCP'),
    (17, 'UDP');

INSERT INTO rules (id, code, name) VALUES
    (1, 'ПЖ-1', 'Обращение к опасной службе'),
    (2, 'ПЖ-2', 'Признак подбора пароля'),
    (3, 'ПЖ-3', 'Признак сканирования портов'),
    (4, 'ПЖ-4', 'Разрешённое обращение к подозрительному порту'),
    (11, 'ПК-1', 'Включён Telnet'),
    (12, 'ПК-2', 'Удалённый доступ не ограничен'),
    (13, 'ПК-3', 'Устаревшая версия SSH'),
    (14, 'ПК-4', 'Стандартная строка сообщества SNMP'),
    (15, 'ПК-5', 'Доступ SNMP на запись'),
    (16, 'ПК-6', 'Отключена защита паролей в конфигурации'),
    (17, 'ПК-7', 'Слабая защита привилегированного режима'),
    (18, 'ПК-8', 'Включено управление по HTTP'),
    (19, 'ПК-9', 'Список доступа разрешает весь трафик');

COMMIT;
