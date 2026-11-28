-- Enterprise AI runtime and shadow AI, last 24 hours.
-- Model Armor verdicts in cymbal-fintech and Chrome Enterprise data controls in cymbal-bank, one row per user and control.
WITH model_armor AS (
  FROM events
  |> WHERE TIMESTAMP_SECONDS(metadata.event_timestamp.seconds) >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
       AND metadata.log_type = 'GCP_CLOUDAUDIT'
       AND 'cymbal-fintech' IN UNNEST(metadata.base_labels.namespaces)
  |> EXTEND
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'sanitizationVerdict' LIMIT 1) AS verdict,
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'sanitizationVerdictReason' LIMIT 1) AS reason,
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'sanitizationInput_text' LIMIT 1) AS prompt_text,
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'userIamPrincipal' LIMIT 1) AS iam_principal,
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'template_id' LIMIT 1) AS template_id
  -- Keep blocks, plus prompt injection matches that an inspect-only template let through.
  |> WHERE verdict = 'MODEL_ARMOR_SANITIZATION_VERDICT_BLOCK' OR reason LIKE 'Prompt Injection%'
  |> AGGREGATE
       COUNT(*) AS events,
       ANY_VALUE(SUBSTR(prompt_text, 1, 120)) AS sample,
       MIN(TIMESTAMP_SECONDS(metadata.event_timestamp.seconds)) AS first_seen,
       MAX(TIMESTAMP_SECONDS(metadata.event_timestamp.seconds)) AS last_seen
     GROUP BY
       iam_principal AS actor,
       template_id AS control,
       REPLACE(verdict, 'MODEL_ARMOR_SANITIZATION_VERDICT_', '') AS outcome,
       reason AS finding
  |> SELECT 'Model Armor' AS surface, 'cymbal-fintech' AS namespace, actor, control, outcome, finding, events, sample, first_seen, last_seen
),
chrome AS (
  FROM events
  |> WHERE TIMESTAMP_SECONDS(metadata.event_timestamp.seconds) >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
       AND metadata.log_type = 'CHROME_MANAGEMENT'
       AND 'cymbal-bank' IN UNNEST(metadata.base_labels.namespaces)
       AND metadata.product_event_type = 'sensitiveDataEvent'
  |> EXTEND
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'trigger_type' LIMIT 1) AS trigger_type,
       (SELECT f.value.string_value FROM UNNEST(additional.fields) AS f WHERE f.key = 'chrome_extension_name' LIMIT 1) AS extension_name,
       CAST(security_result[SAFE_OFFSET(0)].action[SAFE_OFFSET(0)] AS STRING) AS action
  |> AGGREGATE
       COUNT(*) AS events,
       ANY_VALUE(target.url) AS sample,
       MIN(TIMESTAMP_SECONDS(metadata.event_timestamp.seconds)) AS first_seen,
       MAX(TIMESTAMP_SECONDS(metadata.event_timestamp.seconds)) AS last_seen
     GROUP BY
       principal.user.userid AS actor,
       security_result[SAFE_OFFSET(0)].rule_name AS control,
       IF(action = 'BLOCK', 'BLOCK', 'AUDIT') AS outcome,
       CONCAT(
         IF(trigger_type = 'WEB_CONTENT_UPLOAD', 'Clipboard paste', 'File upload'),
         IF(extension_name IS NULL, '', CONCAT(' via extension ', extension_name))) AS finding
  |> SELECT 'Chrome Enterprise' AS surface, 'cymbal-bank' AS namespace, actor, control, outcome, finding, events, sample, first_seen, last_seen
)
FROM model_armor
|> UNION ALL (FROM chrome)
|> ORDER BY surface DESC, events DESC, last_seen DESC
|> LIMIT 100
