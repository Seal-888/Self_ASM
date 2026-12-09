#!/bin/sh
# nuclei 템플릿을 볼륨에 준비한다. 실패해도 워커는 뜬다(standard/deep 스캔의 nuclei 단계만 실패 처리됨).
set -u
if [ "${NUCLEI_AUTO_UPDATE_TEMPLATES:-true}" = "true" ]; then
  echo "[entrypoint] updating nuclei templates in ${NUCLEI_TEMPLATES_DIR}"
  timeout 300 nuclei -update-templates -update-template-dir "${NUCLEI_TEMPLATES_DIR}" -disable-update-check -silent \
    || echo "[entrypoint] WARN: nuclei template update failed"
fi
if [ -z "$(ls -A "${NUCLEI_TEMPLATES_DIR}" 2>/dev/null)" ]; then
  echo "[entrypoint] WARN: ${NUCLEI_TEMPLATES_DIR} is empty; nuclei stage will fail until templates are installed"
fi
exec "$@"
