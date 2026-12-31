FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

ARG SOURCE_REVISION=unknown
ARG IMAGE_VARIANT=unknown
ARG ADMISSION_POLICY_ID=p4.worker.production.v1
ARG ATTESTATION_KEY_ID=unknown
LABEL org.opencontainers.image.title="Echo Certification Forge Worker" \
      org.opencontainers.image.description="Purpose-built tenant-scoped control-plane worker image" \
      org.opencontainers.image.source="https://github.com/ECHO-OMEGA-PRIME/echo-certification-forge" \
      org.opencontainers.image.revision="${SOURCE_REVISION}" \
      org.opencontainers.image.base.name="python:3.12-alpine" \
      org.opencontainers.image.base.digest="sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc" \
      echo.certforge.image.role="worker" \
      echo.certforge.image.variant="${IMAGE_VARIANT}" \
      echo.certforge.admission.policy="${ADMISSION_POLICY_ID}" \
      echo.certforge.attestation.key_id="${ATTESTATION_KEY_ID}" \
      echo.certforge.image.schema="1.2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/echo \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    ECHO_CERTFORGE_DB=/state/certforge.sqlite3 \
    ECHO_CERTFORGE_EVIDENCE_ROOT=/state/evidence \
    ECHO_CERTFORGE_POLICY=/opt/echo/policies/mandatory-rules.v1.json \
    ECHO_CERTFORGE_TRUSTED_KEYS=/state/trusted-public-keys

COPY images/requirements.lock /tmp/requirements.lock
# apk is the only step that needs the network. A stalled transfer is cut after 30s; three tries, then fail.
RUN apk upgrade --no-cache \
        --timeout 30 \
    || apk upgrade --no-cache --timeout 30 \
    || apk upgrade --no-cache --timeout 30
# "wheels" is a named build context that scripts/build_p4_images.py fills and checks on the host
# (--build-context wheels=DIR). Without it the build stops at "docker.io/library/wheels".
RUN --mount=type=bind,from=wheels,target=/wheels \
    python -m pip install --root-user-action=ignore --no-cache-dir --no-index --find-links=/wheels --require-hashes --no-deps -r /tmp/requirements.lock
RUN rm -f /tmp/requirements.lock \
    && addgroup -S -g 65532 certforge \
    && adduser -S -D -H -u 65532 -G certforge -s /sbin/nologin certforge \
    && mkdir -p /opt/echo /state /run/certforge \
    && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} + \
    && chown -R 65532:65532 /opt/echo /state /run/certforge

COPY --chown=65532:65532 src/echo_certification_forge /opt/echo/echo_certification_forge
COPY --chown=65532:65532 policies /opt/echo/policies

WORKDIR /state
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).read()"]

CMD ["uvicorn", "echo_certification_forge.app:app", "--host", "127.0.0.1", "--port", "8080", "--no-access-log"]
