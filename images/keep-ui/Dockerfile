# keep-ui 0.55.0 (digest-pinned) plus the Alpine package fixes (ADR-046).
# Next.js 15.5.9 is replaced by 15.5.29 (released 2026-11-03, older than the 7-day rule): the lowest release that fixes every open
# next advisory, same minor line. The standalone server only runs `node server.js`, so npm, npx and corepack are removed; their bundled
# tar and cross-spawn carried two critical findings and are never used at runtime. Six build-time packages in the standalone
# node_modules are replaced by the lowest release that fixes their open advisories on the same major line (all older than 7 days);
# serialize-javascript goes 6 to 7 (its only fix) and is a bundler helper the server does not load.
FROM us-central1-docker.pkg.dev/keephq/keep/keep-ui@sha256:353893237bd225c05f68f23e5c5081c4ae03a24acf52b5857260b61b200d161b
USER root
RUN apk upgrade --no-cache \
 && cd /tmp && npm pack next@15.5.29 --silent >/dev/null && tar xzf next-15.5.29.tgz \
 && rm -rf /app/node_modules/next && mv package /app/node_modules/next && rm -rf /tmp/next-15.5.29.tgz \
 && for spec in browserslist@4.28.7 fast-uri@3.1.7 immutable@5.1.8 nanoid@3.3.18 serialize-javascript@7.0.3 source-map-js@1.2.2; do \
      n=${spec%@*}; v=${spec##*@}; rm -rf /tmp/package; \
      npm pack "$spec" --silent >/dev/null || exit 1; \
      tar xzf "$n"-*.tgz || exit 1; \
      rm -rf "/app/node_modules/$n" && mv package "/app/node_modules/$n" || exit 1; \
      rm -f /tmp/*.tgz; \
      [ "$(node -p "require('/app/node_modules/$n/package.json').version")" = "$v" ] || { echo "$n is not $v" >&2; exit 1; }; \
    done \
 && rm -rf /root/.npm \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
USER nextjs
