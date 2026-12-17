FROM node:20-alpine3.20

WORKDIR /app

COPY package.json package-lock.json index.js komari-v2.js ./

# node-pty prebuilt loader only checks prebuilds/linux-<arch>, so on Alpine
# copy the musl build over the glibc one after installing with scripts skipped.
RUN apk add --no-cache libstdc++ && npm ci --omit=dev --ignore-scripts && \
    ARCH="$(node -p process.arch)" && \
    cp -f "node_modules/@homebridge/node-pty-prebuilt-multiarch/prebuilds/linux-musl-${ARCH}/pty.node" \
          "node_modules/@homebridge/node-pty-prebuilt-multiarch/prebuilds/linux-${ARCH}/pty.node" && \
    chmod +x index.js

EXPOSE 3000

CMD ["node", "index.js"]
