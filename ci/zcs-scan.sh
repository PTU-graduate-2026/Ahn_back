#!/usr/bin/env bash
# ZeroCheck SBOM CI 스크립트
# 파일을 올려 분석을 시키고, 정책 판정이 BLOCK(옵션에 따라 REVIEW)이면 종료 코드 1로 빌드를 실패시킨다.
#
# 필요한 환경변수
#   ZCS_URL    서버 주소 (예: https://zerocheck-sbom.store)
#   ZCS_TOKEN  ZCS에서 발급한 API 토큰 (zcs_...)
# 선택
#   ZCS_FAIL_ON   BLOCK(기본) | REVIEW  (REVIEW면 검토 필요도 실패 처리)
#   ZCS_TIMEOUT   분석 대기 최대 초 (기본 600)
#
# 사용법: ./zcs-scan.sh package-lock.json
set -euo pipefail

FILE="${1:?분석할 파일 경로를 넘겨주세요. 예: ./zcs-scan.sh pom.xml}"
: "${ZCS_URL:?ZCS_URL 이 필요합니다}"
: "${ZCS_TOKEN:?ZCS_TOKEN 이 필요합니다}"
FAIL_ON="${ZCS_FAIL_ON:-BLOCK}"
TIMEOUT="${ZCS_TIMEOUT:-600}"

json_get() { python3 -c "import sys,json; d=json.load(sys.stdin); print(d$1)" 2>/dev/null; }

echo "[ZCS] 업로드: $FILE"
UPLOAD=$(curl -sS -H "Authorization: Bearer $ZCS_TOKEN" -F "file=@$FILE" "$ZCS_URL/api/ci/scan" || true)
FILE_SEQ=$(echo "$UPLOAD" | json_get "['data']['fileSeq']" || true)
if [ -z "$FILE_SEQ" ]; then
  echo "[ZCS] 업로드 실패. 서버 응답: $UPLOAD" >&2
  exit 2
fi

echo "[ZCS] 분석 대기 (fileSeq=$FILE_SEQ)"
START=$(date +%s)
while true; do
  RES=$(curl -sS -H "Authorization: Bearer $ZCS_TOKEN" "$ZCS_URL/api/ci/scan/$FILE_SEQ")
  STATUS=$(echo "$RES" | json_get "['data']['status']" || true)
  if [ -z "$STATUS" ]; then
    echo "[ZCS] 조회 실패. 서버 응답: $RES" >&2
    exit 2
  fi
  [ "$STATUS" != "PENDING" ] && break
  if [ $(( $(date +%s) - START )) -gt "$TIMEOUT" ]; then
    echo "[ZCS] 시간 초과 (${TIMEOUT}초)" >&2
    exit 2
  fi
  sleep 5
done

if [ "$STATUS" = "FAILED" ]; then
  echo "[ZCS] 분석 실패" >&2
  exit 2
fi

DECISION=$(echo "$RES" | json_get "['data']['decision']")
LABEL=$(echo "$RES" | json_get "['data']['decisionLabel']")
echo "[ZCS] 판정: $DECISION ($LABEL)"
echo "$RES" | python3 -c "
import sys,json
d=json.load(sys.stdin)['data']
print('  Critical %s / High %s / Medium %s' % (d.get('criticalCount'), d.get('highCount'), d.get('mediumCount')))
for v in d.get('violations', []):
    print('  - [%s] %s: %s' % (v['level'], v['title'], v['message']))
"

case "$DECISION" in
  BLOCK) exit 1 ;;
  REVIEW) [ "$FAIL_ON" = "REVIEW" ] && exit 1 || exit 0 ;;
  NONE) echo "[ZCS] 판정할 구성요소가 없습니다." >&2; exit 2 ;;
  *) exit 0 ;;
esac
