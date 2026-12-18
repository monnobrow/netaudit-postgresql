UPDATE audit_records
SET is_deleted = TRUE
WHERE id = $1::bigint AND user_id = $2 AND NOT is_deleted
RETURNING id;
