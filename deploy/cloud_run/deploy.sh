#!/usr/bin/env bash
# Deploy Cymbal Demoverse 2026 Control Center to Cloud Run + Cloud Scheduler.
#
# Prerequisites:
#   source config/env
#   gcloud auth login
#
# Usage:
#   ./deploy/cloud_run/deploy.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT_ID="${CYMBAL_PROJECT_ID:?Set CYMBAL_PROJECT_ID}"
PROJECT_NUMBER="${CYMBAL_PROJECT_NUMBER:?Set CYMBAL_PROJECT_NUMBER}"
CUSTOMER_ID="${CYMBAL_CUSTOMER_ID:?Set CYMBAL_CUSTOMER_ID}"
SECOPS_REGION="${CYMBAL_REGION:-us}"
RUN_REGION="${CYMBAL_CLOUD_RUN_REGION:-us-central1}"
BUCKET_NAME="${CYMBAL_GCS_BUCKET:?Set CYMBAL_GCS_BUCKET}"
BUCKET_NAME="${BUCKET_NAME#gs://}"
BUCKET_NAME="${BUCKET_NAME%/}"
FORWARDER_ID="${CYMBAL_FORWARDER_ID:?Set CYMBAL_FORWARDER_ID}"
ENABLE_DEMO_LABELS="${CYMBAL_ENABLE_DEMO_INGESTION_LABELS:-false}"

SERVICE_NAME="${CYMBAL_SERVICE_NAME:-cymbal-demoverse-control-center}"
SA_NAME="${CYMBAL_RUN_SA_NAME:-cymbal-demoverse-runner}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
IMAGE="gcr.io/${PROJECT_ID}/${SERVICE_NAME}:latest"

echo "=== 1. Ensuring service account ${SA_EMAIL} ==="
if ! gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_NAME}" \
    --project="${PROJECT_ID}" \
    --display-name="Cymbal Demoverse 2026 Cloud Run Runner"
fi

echo "=== 2. Granting least-privilege roles (Chronicle + Service Usage + GCS + Cloud Run Invoker) ==="
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/chronicle.editor" \
  --condition=None \
  --quiet >/dev/null
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/serviceusage.serviceUsageConsumer" \
  --condition=None \
  --quiet >/dev/null
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/storage.objectAdmin" \
  --quiet >/dev/null

echo "=== 3. Building container image ${IMAGE} ==="
CLOUDBUILD_CFG="$(mktemp /tmp/cymbal_cloudbuild.XXXXXX.yaml)"
trap 'rm -f "${CLOUDBUILD_CFG}"' EXIT
cat > "${CLOUDBUILD_CFG}" <<EOF
steps:
  - name: 'gcr.io/cloud-builders/docker'
    args: ['build', '-f', 'deploy/cloud_run/Dockerfile', '-t', '${IMAGE}', '.']
images:
  - '${IMAGE}'
EOF
gcloud builds submit "${REPO_ROOT}" \
  --project="${PROJECT_ID}" \
  --config="${CLOUDBUILD_CFG}"

echo "=== 4. Deploying Cloud Run service ${SERVICE_NAME} (${RUN_REGION}) ==="
gcloud run deploy "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${RUN_REGION}" \
  --image="${IMAGE}" \
  --service-account="${SA_EMAIL}" \
  --no-allow-unauthenticated \
  --memory="1Gi" \
  --cpu="1" \
  --timeout="600" \
  --concurrency="10" \
  --set-env-vars="CYMBAL_PROJECT_ID=${PROJECT_ID},CYMBAL_PROJECT_NUMBER=${PROJECT_NUMBER},CYMBAL_CUSTOMER_ID=${CUSTOMER_ID},CYMBAL_REGION=${SECOPS_REGION},CYMBAL_FORWARDER_ID=${FORWARDER_ID},CYMBAL_GCS_BUCKET=${BUCKET_NAME},CYMBAL_DISABLE_INTERNAL_SCHEDULER=1,CYMBAL_ENABLE_DEMO_INGESTION_LABELS=${ENABLE_DEMO_LABELS}"

SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${RUN_REGION}" --format='value(status.url)')"
echo "Service URL: ${SERVICE_URL}"

gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${RUN_REGION}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/run.invoker" >/dev/null

echo "=== 5. Creating/updating Cloud Scheduler jobs ==="
upsert_job() {
  local job_name="$1"
  local schedule="$2"
  local uri="$3"
  local body="$4"
  local deadline="${5:-180s}"
  if gcloud scheduler jobs describe "${job_name}" --project="${PROJECT_ID}" --location="${RUN_REGION}" >/dev/null 2>&1; then
    gcloud scheduler jobs update http "${job_name}" \
      --project="${PROJECT_ID}" --location="${RUN_REGION}" \
      --schedule="${schedule}" --time-zone="Etc/UTC" \
      --attempt-deadline="${deadline}" \
      --uri="${uri}" --http-method="POST" \
      --update-headers="Content-Type=application/json" --message-body="${body}" \
      --oidc-service-account-email="${SA_EMAIL}" --oidc-token-audience="${SERVICE_URL}" \
      --quiet
  else
    gcloud scheduler jobs create http "${job_name}" \
      --project="${PROJECT_ID}" --location="${RUN_REGION}" \
      --schedule="${schedule}" --time-zone="Etc/UTC" \
      --attempt-deadline="${deadline}" \
      --uri="${uri}" --http-method="POST" \
      --headers="Content-Type=application/json" --message-body="${body}" \
      --oidc-service-account-email="${SA_EMAIL}" --oidc-token-audience="${SERVICE_URL}" \
      --quiet
  fi
}

upsert_job "cymbal-daily-replay" "0 */3 * * *" "${SERVICE_URL}/api/cron/wave-replay" '{}' "300s"
upsert_job "cymbal-noise-tick" "*/5 * * * *" "${SERVICE_URL}/api/noise/tick" '{}' "180s"
upsert_job "cymbal-case-lifecycle" "0 * * * *" "${SERVICE_URL}/api/cron/case-lifecycle" '{"apply":true,"max_cases_per_run":10}' "300s"
gcloud scheduler jobs resume cymbal-case-lifecycle --project="${PROJECT_ID}" --location="${RUN_REGION}" --quiet >/dev/null 2>&1 || true

echo "=== Done! Control Center deployed at ${SERVICE_URL} ==="
