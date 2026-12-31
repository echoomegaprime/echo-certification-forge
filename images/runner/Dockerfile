FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

ARG SOURCE_REVISION=unknown
ARG IMAGE_VARIANT=unknown
ARG ADMISSION_POLICY_ID=p4.runner.production.v1
ARG ATTESTATION_KEY_ID=unknown
LABEL org.opencontainers.image.title="Echo Certification Forge Runner" \
      org.opencontainers.image.description="Purpose-built non-root execution image for isolated Certification Forge runs" \
      org.opencontainers.image.source="https://github.com/ECHO-OMEGA-PRIME/echo-certification-forge" \
      org.opencontainers.image.revision="${SOURCE_REVISION}" \
      org.opencontainers.image.base.name="python:3.12-alpine" \
      org.opencontainers.image.base.digest="sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc" \
      echo.certforge.image.role="runner" \
      echo.certforge.image.variant="${IMAGE_VARIANT}" \
      echo.certforge.admission.policy="${ADMISSION_POLICY_ID}" \
      echo.certforge.attestation.key_id="${ATTESTATION_KEY_ID}" \
      echo.certforge.image.schema="1.2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/echo \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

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
    && mkdir -p /opt/echo /workspace \
    && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} + \
    && chown -R 65532:65532 /opt/echo /workspace

COPY --chown=65532:65532 src/echo_certification_forge /opt/echo/echo_certification_forge

WORKDIR /workspace
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["python", "-c", "import echo_certification_forge"]

CMD ["python", "-c", "import echo_certification_forge; print('echo-certforge-runner-ready')"]
