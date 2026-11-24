# curlimages/curl 8.23.0 plus current Alpine package fixes. Runs as curl_user (uid 100) like the base.
FROM docker.io/curlimages/curl@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93
USER root
RUN apk upgrade --no-cache
USER curl_user
