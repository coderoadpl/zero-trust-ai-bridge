ARG NODE_IMAGE=public.ecr.aws/docker/library/node:24.22.3-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54

FROM ${NODE_IMAGE} AS pnpm
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY .release-dependencies/ /opt/ztab-pnpm/
ARG ZTAB_OFFLINE_DEPS=false
# why: no lockfile covers pnpm itself. When packageManager changes, replace the pin with the output of
# `npm view pnpm@<version> dist.integrity`; a stale pin fails the build.
RUN if [ "$ZTAB_OFFLINE_DEPS" = true ]; then \
      install -m 755 /opt/ztab-pnpm/pnpm /usr/local/bin/pnpm; \
    else \
      set -eu; \
      expected='sha512-pO4F8vc2WCVb1qiYWcBlpFwopX2u+uLIk6Fo7itzFow3uR6D5X6mdlStA/AwMXRkMOi84442LgQmBfuKvIAZLg=='; \
      package="$(node -p 'require("./package.json").packageManager')"; \
      download="$(mktemp -d)"; \
      tarball="$download/$(npm pack --loglevel=error --no-update-notifier --pack-destination "$download" "$package")"; \
      actual="sha512-$(node -p 'crypto.createHash("sha512").update(fs.readFileSync(process.argv[1])).digest("base64")' "$tarball")"; \
      if [ "$actual" != "$expected" ]; then \
        echo "$package has integrity $actual, the Dockerfile pins $expected" >&2; \
        exit 1; \
      fi; \
      npm install --global --ignore-scripts --no-fund --no-audit --no-update-notifier "$tarball"; \
      rm -r "$download"; \
    fi
ENV npm_config_offline=${ZTAB_OFFLINE_DEPS} npm_config_store_dir=/opt/ztab-pnpm/store npm_config_manage_package_manager_versions=false
ARG PNPM_MAX_WORKERS
ARG npm_config_network_concurrency

FROM pnpm AS build
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json ./
COPY core ./core
COPY apps ./apps
COPY scripts/build-cli.ts ./scripts/build-cli.ts
ARG ZTAB_PUBLIC_BASE_PATH=
RUN ZTAB_PUBLIC_BASE_PATH="${ZTAB_PUBLIC_BASE_PATH}" pnpm run build:web
ARG APP_COMMIT_SHA=local
RUN APP_COMMIT_SHA="${APP_COMMIT_SHA}" pnpm run build:cli

FROM pnpm AS prod-deps
RUN pnpm install --frozen-lockfile --prod --ignore-scripts

FROM ${NODE_IMAGE} AS v7-deps
WORKDIR /app
COPY apps/control-plane/image/package.image.json ./package.json
COPY apps/control-plane/image/package-lock.image.json ./package-lock.json
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM ${NODE_IMAGE} AS control-plane-v7
WORKDIR /app
COPY --from=v7-deps /app/node_modules ./node_modules
COPY apps/control-plane/image/package.image.json ./package.json
COPY apps/control-plane/src/app.ts apps/control-plane/src/authority.ts apps/control-plane/src/config.ts apps/control-plane/src/entry.node.ts apps/control-plane/src/mailbox.ts ./apps/control-plane/src/
COPY adapters/crypto/v7-object-id.ts adapters/crypto/v7-process-lock.ts ./adapters/crypto/
COPY adapters/v7-store/database.ts adapters/v7-store/mailbox.ts ./adapters/v7-store/
COPY core/contract/http-status.ts core/contract/v7-mailbox.ts core/contract/v7-record.ts core/contract/v7-relay.ts core/contract/v7-wire.ts ./core/contract/
COPY core/domain/canonical-json.ts core/domain/errors.ts core/domain/primitives.ts core/domain/result.ts core/domain/v7-identity.ts ./core/domain/
COPY core/server/v7-mailbox.ts core/server/v7-objects.ts ./core/server/
RUN install -d -m 0700 -o node -g node /var/lib/ztab-v7
ENV ZTAB_V7_DATA=/var/lib/ztab-v7
USER node
EXPOSE 47317
CMD ["node", "--v8-pool-size=1", "--wasm-num-compilation-tasks=1", "--no-wasm-tier-up", "--no-wasm-dynamic-tiering", "--max-old-space-size=96", "--max-semi-space-size=4", "--wasm-max-mem-pages=4096", "apps/control-plane/src/entry.node.ts"]

FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
COPY --from=prod-deps /app/node_modules ./node_modules
COPY package.json tsconfig.json ./
COPY drizzle ./drizzle
COPY core ./core
COPY adapters ./adapters
COPY apps/server ./apps/server
COPY apps/cli ./apps/cli
COPY scripts/prod-1/envelope.ts scripts/prod-1/backup-dir.ts scripts/prod-1/off-node-target.ts scripts/prod-1/off-node-backup.ts ./scripts/prod-1/
COPY --chmod=755 apps/cli/ztab-owner /usr/local/bin/ztab
COPY --from=build /app/dist/web ./dist/web
COPY --from=build /app/dist/cli ./dist/cli
ARG APP_COMMIT_SHA=local
ARG ZTAB_PUBLIC_BASE_PATH=
ENV APP_COMMIT_SHA=${APP_COMMIT_SHA} \
    ZTAB_PUBLIC_BASE_PATH=${ZTAB_PUBLIC_BASE_PATH} \
    WEB_DIST_DIR=/app/dist/web \
    CLI_DIST_DIR=/app/dist/cli
USER node
EXPOSE 47310
CMD ["node", "--import", "tsx", "apps/server/src/entry.node.ts"]
