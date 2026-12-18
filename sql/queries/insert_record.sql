WITH device AS (
    INSERT INTO devices (user_id, name) SELECT $16::int, $3::text WHERE $3 <> ''
    ON CONFLICT (user_id, name) DO UPDATE SET name = EXCLUDED.name
    RETURNING id
)
INSERT INTO audit_records (record_type, occurred_at, device_id, src_ip, dst_ip, src_port,
                           dst_port, protocol_id, rule_id, parameter, value, threat_description,
                           severity, correlated_id, is_deleted, user_id)
VALUES ($1::int, to_timestamp($2::double precision) AT TIME ZONE 'UTC', (SELECT id FROM device),
        NULLIF($4, ''), NULLIF($5, ''), $6::int, $7::int, NULLIF($8::int, 0),
        NULLIF($9::int, 0), $10, $11, $12, $13::int, NULLIF($14::int, 0), $15::boolean, $16::int)
RETURNING id;
