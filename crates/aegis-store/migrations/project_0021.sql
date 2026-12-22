-- Two repairs to history that 0.12.0 and earlier wrote (0.12.1). No table
-- changes.
--
-- A CONNECT row kept its `host:port` in `path`, so every address built from
-- the row had the host twice. The host and port have columns of their own;
-- the path is now empty, as a CONNECT names none. The request head still
-- holds the line as sent.
UPDATE exchange SET path = '' WHERE method = 'CONNECT' AND path NOT LIKE '/%';
DELETE FROM exchange_url_fts
 WHERE rowid IN (SELECT id FROM exchange WHERE method = 'CONNECT' AND path = '');
INSERT INTO exchange_url_fts (rowid, url)
SELECT id,
       scheme || '://' || host
       || CASE WHEN (scheme = 'https' AND port = 443) OR (scheme = 'http' AND port = 80)
               THEN '' ELSE ':' || port END
  FROM exchange WHERE method = 'CONNECT' AND path = '';

-- A row whose connection ended before its response was left open for good and
-- read as still waiting. Nothing is running while a project is being
-- upgraded, so whatever is open here never ended.
UPDATE exchange
   SET error = 'no response was recorded: the connection, or Aegis, closed first'
 WHERE source IN ('proxy', 'repeater')
   AND status IS NULL AND error IS NULL AND duration_ms IS NULL AND response_head IS NULL;

-- migrations/down/project_0021.sql takes it back to 20.
