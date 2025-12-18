#!/usr/bin/env bash
set -euo pipefail

: "${AWS_REGION:?required}"
: "${ECR_LIMIT_PER_REPO:=10}"
: "${TRIVY_SEVERITY:=CRITICAL,HIGH}"
: "${TRIVY_TIMEOUT:=10m}"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
REGISTRY="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"

echo "[info] region=${AWS_REGION}"
echo "[info] registry=${REGISTRY}"
echo "[info] per-repo limit=${ECR_LIMIT_PER_REPO}"

repos=$(aws ecr describe-repositories \
  --region "${AWS_REGION}" \
  --query 'repositories[].repositoryName' \
  --output text)

tmp_targets="$(mktemp)"
trap 'rm -f "$tmp_targets"' EXIT

for repo in $repos; do
  aws ecr describe-images \
    --region "${AWS_REGION}" \
    --repository-name "$repo" \
    --no-paginate \
    --output json \
  | jq -r --arg repo "$repo" --arg reg "$REGISTRY" --argjson n "$ECR_LIMIT_PER_REPO" '
      .imageDetails
      | sort_by(.imagePushedAt) | reverse
      | .[0:$n][]
      | select(.imageDigest != null)
      | "\($reg)/\($repo)@\(.imageDigest)"
    ' >> "$tmp_targets" || true
done

targets=$(sort -u "$tmp_targets" | sed '/^$/d')
count=$(echo "$targets" | wc -l | tr -d ' ')

echo "[info] unique targets=${count}"
if [ "$count" -eq 0 ]; then
  echo "[warn] no targets found"
  exit 0
fi

for image in $targets; do
  echo "=== [scan] $image ==="
  trivy image \
    --timeout "$TRIVY_TIMEOUT" \
    --severity "$TRIVY_SEVERITY" \
    --ignore-unfixed \
    --no-progress \
    "$image" || true
done

echo "[done]"
