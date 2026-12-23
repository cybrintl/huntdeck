# The site and the API in one container, with no dependencies to install.
# Build the bundle first: npm run corpus && npm run build && npm run bundle
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app
COPY build/huntdeck/ ./
USER node
ENV HOST=0.0.0.0 PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["node", "-e", "fetch('http://127.0.0.1:' + process.env.PORT + '/healthz').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "huntdeck.mjs"]
CMD ["serve"]
