FROM node:24-bookworm-slim AS build
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10.34.9 --activate
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/agents/package.json packages/agents/package.json
COPY packages/config/package.json packages/config/package.json
COPY packages/contracts/package.json packages/contracts/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/evaluation/package.json packages/evaluation/package.json
COPY packages/intelligence/package.json packages/intelligence/package.json
COPY packages/risk/package.json packages/risk/package.json
COPY packages/scanners/package.json packages/scanners/package.json
COPY packages/security/package.json packages/security/package.json
COPY packages/shared/package.json packages/shared/package.json
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm --filter @sentinel/web build

FROM nginx:stable-alpine AS runtime
COPY infrastructure/docker/nginx.conf /etc/nginx/nginx.conf
COPY --from=build --chown=101:101 /app/apps/web/dist /usr/share/nginx/html
RUN mkdir -p /tmp/nginx /var/cache/nginx && chown -R 101:101 /tmp/nginx /var/cache/nginx /usr/share/nginx/html
USER 101:101
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
