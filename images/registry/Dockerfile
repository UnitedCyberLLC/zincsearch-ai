# registry 3.1.2 (the latest tag) with the Alpine packages upgraded. Only the OS layer changes; the registry binary and its
# Go findings are upstream's. No USER line: the base image's user and entrypoint stay as published.
FROM docker.io/library/registry@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
RUN apk upgrade --no-cache
