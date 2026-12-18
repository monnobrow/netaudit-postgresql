WITH device AS (
    INSERT INTO devices (user_id, name) SELECT $16::int, $3::text WHERE $3 <> ''
    ON CONFLICT (user_id, name) DO UPDATE SET name = EXCLUDED.name
    RETURNING id
)
UPDATE audit_records SET record_type = $1::int,
       occurred_at = to_timestamp($2::double precision) AT TIME ZONE 'UTC',
       device_id = (SELECT id FROM device), src_ip = NULLIF($4, ''), dst_ip = NULLIF($5, ''),
       src_port = $6::int, dst_port = $7::int, protocol_id = NULLIF($8::int, 0),
       rule_id = NULLIF($9::int, 0), parameter = $10, value = $11, threat_description = $12,
       severity = $13::int, correlated_id = NULLIF($14::int, 0), is_deleted = $15::boolean
 WHERE user_id = $16 AND id = $17::bigint AND NOT is_deleted
 RETURNING id;
