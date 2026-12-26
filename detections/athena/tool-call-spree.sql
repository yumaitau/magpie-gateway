-- Same check as sentinel/tool-call-spree.kql (10 minute window), for newline-delimited JSON in S3.
-- Column names follow sentinel_record. Adjust them if the crawler lowercases keys.
SELECT agentid,
       actor,
       from_unixtime(floor(to_unixtime(from_iso8601_timestamp(timegenerated)) / 600) * 600) AS window_start,
       count(*) AS calls,
       count(DISTINCT tool) AS distinct_tools
FROM magpie_audit
WHERE from_iso8601_timestamp(timegenerated) > current_timestamp - INTERVAL '1' HOUR
  AND kind = 'decision'
  AND tool <> ''
GROUP BY 1, 2, 3
HAVING count(*) >= 100 OR count(DISTINCT tool) >= 15;
