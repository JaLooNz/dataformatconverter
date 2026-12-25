# syntax=docker/dockerfile:1

# ---- Stage 1: test ----
# Runs the test suite so a broken build never produces an image.
# Runs on the build machine's own architecture (no QEMU), since the app is plain JS.
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS test
WORKDIR /app
COPY package.json ./
COPY server.js ./
COPY tools ./tools
COPY public ./public
COPY test ./test
RUN npm test
# Release version (yy.mm.dd, set by CI), recorded with the service worker's precache manifest.
ARG APP_VERSION=dev
RUN node tools/build-precache.js --version "$APP_VERSION"

# ---- Stage 2: runtime ----
# Distroless image: Node.js only, no shell or package manager, runs as non-root.
# Pinned by digest; Renovate opens PRs when a new digest is published.
FROM gcr.io/distroless/nodejs22-debian13:nonroot@sha256:985b7a195968208e02e7af9713e0941b395b71a0cc861f218991076a73a28533
WORKDIR /app
ARG APP_VERSION=dev
ENV NODE_ENV=production \
    APP_VERSION=$APP_VERSION \
    PORT=8080 \
    HOST=0.0.0.0
COPY --from=test /app/package.json /app/server.js ./
COPY --from=test /app/tools ./tools
COPY --from=test /app/public ./public
EXPOSE 8080
USER nonroot
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "require('http').get('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"]
CMD ["server.js"]
