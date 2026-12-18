SELECT a.id, a.record_type, EXTRACT(EPOCH FROM a.occurred_at)::bigint,
       COALESCE(d.name, ''), COALESCE(a.src_ip, ''), COALESCE(a.dst_ip, ''),
       a.src_port, a.dst_port, COALESCE(a.protocol_id, 0), COALESCE(a.rule_id, 0),
       a.parameter, a.value, a.threat_description, a.severity,
       COALESCE(a.correlated_id, 0), a.is_deleted
  FROM audit_records a
  LEFT JOIN devices d ON d.id = a.device_id
WHERE a.id = $1::bigint AND a.user_id = $2;
