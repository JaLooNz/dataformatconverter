# syntax=docker/dockerfile:1

# ---- Stage 1: test ----
# Runs the test suite so a broken build never produces an image.
# Runs on the build machine's own architecture (no QEMU), since the app is plain JS.
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS test
WORKDIR /app
COPY package.json ./
COPY server.js ./
COPY public ./public
COPY test ./test
RUN npm test

# ---- Stage 2: runtime ----
# Distroless image: Node.js only, no shell or package manager, runs as non-root.
# Pinned by digest; Renovate opens PRs when a new digest is published.
FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e
WORKDIR /app
ENV NODE_ENV=production \
    PORT=8080 \
    HOST=0.0.0.0
COPY --from=test /app/package.json /app/server.js ./
COPY --from=test /app/public ./public
EXPOSE 8080
USER nonroot
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "require('http').get('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"]
CMD ["server.js"]
