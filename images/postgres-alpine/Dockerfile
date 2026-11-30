# postgres:17-alpine with the Alpine packages upgraded (libxml2 fixes). Base pinned by index digest: the rebuilt upstream tag.
# The gosu binary is left as shipped (owner decision: no binary swaps), so its Go standard library findings remain.
FROM postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
RUN apk upgrade --no-cache
