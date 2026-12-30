# keep-api 0.55.0 (digest-pinned) plus the Alpine package fixes (ADR-046) and the Python package fixes in upgrades.txt.
# upgrades.txt holds the lowest fixed version of each vulnerable package, none released in the last 7 days. cryptography,
# pyOpenSSL (auth0-python caps cryptography below 44), starlette (fastapi 0.115 caps it below 0.42), urllib3 and
# python-multipart (keep 0.55.0 caps them below 2.7 and 0.19) stay as shipped until a newer Keep release. snowflake-connector-python
# 3.18.1 has no musl wheel, so snowflake-connector-python (critical CVE-2026-15925) is removed instead: only the optional Snowflake
# provider imports it. awscli is removed with docutils and colorama, which only it needs (awscli caps docutils at 0.19, CVE fixed
# in a later release): Keep imports it only inside the EKS provider's token helper, and this Keep has no EKS provider configured.
FROM us-central1-docker.pkg.dev/keephq/keep/keep-api@sha256:26f2ccedd4b3b0dac1fa3fac05831ba65d6fb8f1211bf523170792bc7ca66598
USER root
COPY upgrades.txt /tmp/upgrades.txt
RUN apk upgrade --no-cache \
 && /venv/bin/python -m pip install --no-cache-dir --no-deps -r /tmp/upgrades.txt \
 && /venv/bin/python -m pip check \
 && /venv/bin/python -m pip uninstall -y snowflake-connector-python awscli docutils colorama \
 && rm -f /tmp/upgrades.txt
USER keep
