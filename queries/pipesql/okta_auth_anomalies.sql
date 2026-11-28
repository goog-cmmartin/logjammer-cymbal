-- Okta authentication anomalies in cymbal-hq, last 24 hours.
-- One row per finding. entity is a source address for password spray and a user for the other two.
WITH okta AS (
  FROM events
  |> WHERE TIMESTAMP_SECONDS(metadata.event_timestamp.seconds) >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
       AND metadata.log_type = 'OKTA'
       AND 'cymbal-hq' IN UNNEST(metadata.base_labels.namespaces)
       AND metadata.product_event_type IN (
         'user.session.start',
         'system.push.send_factor_verify_push',
         'user.mfa.okta_verify.deny_push',
         'user.account.report_suspicious_activity_by_enduser')
  |> SELECT
       TIMESTAMP_SECONDS(metadata.event_timestamp.seconds) AS event_time,
       metadata.product_event_type AS okta_event,
       principal.ip[SAFE_OFFSET(0)] AS src_ip,
       principal.ip_geo_artifact[SAFE_OFFSET(0)].network.asn AS asn,
       principal.ip_geo_artifact[SAFE_OFFSET(0)].network.carrier_name AS carrier,
       LOWER(REGEXP_EXTRACT(COALESCE(NULLIF(principal.user.userid, ''), NULLIF(target.user.email_addresses[SAFE_OFFSET(0)], ''), NULLIF(target.user.userid, '')), r'^[^@]+')) AS okta_user,
       CAST(security_result[SAFE_OFFSET(0)].action[SAFE_OFFSET(0)] AS STRING) AS action
)
-- 1. Password spray: one source address failing sign-in for several users.
FROM okta
|> WHERE okta_event = 'user.session.start' AND action = 'BLOCK'
|> AGGREGATE
     COUNT(*) AS events,
     COUNT(DISTINCT okta_user) AS distinct_users,
     COUNT(DISTINCT asn) AS distinct_asns,
     STRING_AGG(DISTINCT carrier, ', ') AS carriers,
     STRING_AGG(DISTINCT okta_user, ', ') AS detail,
     MIN(event_time) AS first_seen,
     MAX(event_time) AS last_seen
   GROUP BY src_ip AS entity
|> WHERE distinct_users >= 3
|> EXTEND 'Password spray' AS anomaly
|> SELECT anomaly, entity, events, distinct_users, distinct_asns, carriers, detail, first_seen, last_seen
-- 2. MFA push fatigue: repeated pushes that the user denies or reports.
|> UNION ALL (
  FROM okta
  |> WHERE okta_event != 'user.session.start'
  |> AGGREGATE
       COUNTIF(okta_event = 'system.push.send_factor_verify_push') AS pushes_sent,
       COUNTIF(okta_event = 'user.mfa.okta_verify.deny_push') AS pushes_denied,
       COUNTIF(okta_event = 'user.account.report_suspicious_activity_by_enduser') AS reports,
       COUNT(DISTINCT asn) AS distinct_asns,
       STRING_AGG(DISTINCT carrier, ', ') AS carriers,
       MIN(event_time) AS first_seen,
       MAX(event_time) AS last_seen
     GROUP BY okta_user AS entity
  |> WHERE pushes_denied >= 2 OR reports >= 1
  |> SELECT
       'MFA push fatigue' AS anomaly, entity, pushes_sent AS events, 1 AS distinct_users, distinct_asns, carriers,
       CONCAT(CAST(pushes_sent AS STRING), ' pushes sent, ', CAST(pushes_denied AS STRING), ' denied, ', CAST(reports AS STRING), ' reported as suspicious') AS detail,
       first_seen, last_seen
)
-- 3. Multi-ASN sign-ins: one user signing in successfully from two or more networks.
|> UNION ALL (
  FROM okta
  |> WHERE okta_event = 'user.session.start' AND action = 'ALLOW' AND asn IS NOT NULL
  |> AGGREGATE
       COUNT(*) AS events,
       COUNT(DISTINCT asn) AS distinct_asns,
       STRING_AGG(DISTINCT carrier, ', ') AS carriers,
       STRING_AGG(DISTINCT src_ip, ', ') AS detail,
       MIN(event_time) AS first_seen,
       MAX(event_time) AS last_seen
     GROUP BY okta_user AS entity
  |> WHERE distinct_asns >= 2
  |> SELECT 'Multi-ASN sign-ins' AS anomaly, entity, events, 1 AS distinct_users, distinct_asns, carriers, detail, first_seen, last_seen
)
|> ORDER BY anomaly, events DESC
|> LIMIT 50
