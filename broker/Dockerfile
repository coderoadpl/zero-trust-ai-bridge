FROM public.ecr.aws/docker/library/node:24.22.3-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
WORKDIR /app
COPY main.ts server.ts connect.ts ./
USER node
EXPOSE 47320
ENTRYPOINT ["node", "main.ts"]
