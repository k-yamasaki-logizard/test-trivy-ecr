#!/usr/bin/env bash
set -euo pipefail

# ===== 固定設定（あなたの指定） =====
AWS_REGION=${AWS_REGION:?}
S3_BUCKET=${S3_BUCKET:?}
SNS_TOPIC_NAME=${SNS_TOPIC_NAME:?}

# ===== 可変設定（ECS Task Definitionで上書き可）=====
ECR_LIMIT_PER_REPO="${ECR_LIMIT_PER_REPO:-10}"
TRIVY_TIMEOUT="${TRIVY_TIMEOUT:-10m}"

# ===== 初期化 =====
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
REGISTRY="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"
SNS_TOPIC_ARN="arn:aws:sns:${AWS_REGION}:${ACCOUNT_ID}:${SNS_TOPIC_NAME}"

TODAY="$(date -u +%F)"
REPORT_DIR="/tmp/trivy-report"
REPORT_JSON="${REPORT_DIR}/report.json"
S3_KEY="trivy/${TODAY}/report.json"

mkdir -p "${REPORT_DIR}"
echo "[]" > "${REPORT_JSON}"

echo "[info] region=${AWS_REGION}"
echo "[info] registry=${REGISTRY}"
echo "[info] per-repo limit=${ECR_LIMIT_PER_REPO}"
echo "[info] report=${REPORT_JSON}"

# ===== ECR repo 一覧取得 =====
repos=$(aws ecr describe-repositories \
  --region "${AWS_REGION}" \
  --query 'repositories[].repositoryName' \
  --output text)

critical_found=false

# ===== 各 repo の最新 N digest をスキャン =====
for repo in $repos; do
  images=$(aws ecr describe-images \
    --region "${AWS_REGION}" \
    --repository-name "$repo" \
    --no-paginate \
    --output json \
  | jq -r --argjson n "$ECR_LIMIT_PER_REPO" '
      .imageDetails
      | sort_by(.imagePushedAt) | reverse
      | .[0:$n][]
      | select(.imageDigest != null)
      | .imageDigest
    ')

  for digest in $images; do
    image="${REGISTRY}/${repo}@${digest}"
    echo "=== [scan] ${image} ==="

    tmp="/tmp/trivy-one.json"

    # CRITICAL のみを JSON で取得
    trivy image \
      --severity CRITICAL \
      --timeout "${TRIVY_TIMEOUT}" \
      --ignore-unfixed \
      --format json \
      --output "$tmp" \
      "$image" || true

    # CRITICAL が含まれるか判定
    if jq -e '[.Results[]?.Vulnerabilities[]? | select(.Severity=="CRITICAL")] | length > 0' "$tmp" >/dev/null; then
      critical_found=true

      # レポートに追記
      jq --arg repo "$repo" --arg image "$image" --arg digest "$digest" \
        --slurpfile current "$REPORT_JSON" '
        $current[0] + [{
          repository: $repo,
          image: $image,
          digest: $digest,
          results: .
        }]
      ' "$tmp" > "${REPORT_JSON}.new"

      mv "${REPORT_JSON}.new" "$REPORT_JSON"
    fi

    rm -f "$tmp"
  done
done

# ===== S3 アップロード & 通知 =====
if [ "$critical_found" = true ]; then
  echo "[info] CRITICAL detected. Uploading report to S3."

  aws s3 cp "$REPORT_JSON" "s3://${S3_BUCKET}/${S3_KEY}" --region "${AWS_REGION}"

  presigned_url=$(aws s3 presign \
    "s3://${S3_BUCKET}/${S3_KEY}" \
    --expires-in 86400 \
    --region "${AWS_REGION}")

  aws sns publish \
    --topic-arn "$SNS_TOPIC_ARN" \
    --region "${AWS_REGION}" \
    --subject "[Trivy][CRITICAL] vulnerabilities detected (${TODAY})" \
    --message "Trivy detected CRITICAL vulnerabilities.

Report date: ${TODAY}
S3 location: s3://${S3_BUCKET}/${S3_KEY}

Download (valid 24h):
${presigned_url}
"

  echo "[info] Notification sent."
else
  echo "[info] No CRITICAL vulnerabilities found."
fi

echo "[done]"
