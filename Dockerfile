# 公式Trivyイメージをベースにする（バージョン固定推奨）
FROM aquasec/trivy:0.57.1

# awscli / jq / bash を追加
# trivy公式イメージは alpine 系なので apk が使えます
RUN apk add --no-cache \
    bash \
    jq \
    python3 \
    py3-pip \
    && pip3 install --no-cache-dir --break-system-packages awscli \
    && aws --version \
    && jq --version \
    && trivy --version

# デフォルト値（ECS側で上書き可）
ENV AWS_REGION=ap-northeast-1 \
    ECR_LIMIT_PER_REPO=10 \
    TRIVY_SEVERITY=CRITICAL,HIGH \
    TRIVY_TIMEOUT=10m

COPY scan-ecr.sh /usr/local/bin/scan-ecr.sh
RUN chmod +x /usr/local/bin/scan-ecr.sh

ENTRYPOINT ["/usr/local/bin/scan-ecr.sh"]
