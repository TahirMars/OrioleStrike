ARG GOLANG_IMAGE=docker.m.daocloud.io/library/golang:1.22-alpine
ARG RUNTIME_IMAGE=docker.m.daocloud.io/library/alpine:3.20

# Build context is ingress/ (see compose). Sources live under web/.
FROM ${GOLANG_IMAGE} AS build
WORKDIR /src
COPY web/go.mod ./
COPY web/*.go ./
RUN CGO_ENABLED=0 go build -o /out/oriole-edge-web .

FROM ${RUNTIME_IMAGE}
RUN adduser -D -H oriole && mkdir -p /repo_drop/diagnostics && chown -R oriole:oriole /repo_drop
USER oriole
COPY --from=build /out/oriole-edge-web /usr/local/bin/oriole-edge-web
COPY repo_drop/AGENTS.md /repo_drop/AGENTS.md
COPY repo_drop/diagnostics/ /repo_drop/diagnostics/
ENV AGENTS_MD_PATH=/repo_drop/AGENTS.md
ENV DIAGNOSTICS_DIR=/repo_drop/diagnostics
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/oriole-edge-web"]
