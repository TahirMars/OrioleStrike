ARG GOLANG_IMAGE=docker.m.daocloud.io/library/golang:1.22-alpine
ARG RUNTIME_IMAGE=docker.m.daocloud.io/library/alpine:3.20

FROM ${GOLANG_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -o /out/oriole-edge-web .

FROM ${RUNTIME_IMAGE}
RUN adduser -D -H oriole && mkdir -p /repo_drop && chown oriole:oriole /repo_drop
USER oriole
COPY --from=build /out/oriole-edge-web /usr/local/bin/oriole-edge-web
ENV AGENTS_MD_PATH=/repo_drop/AGENTS.md
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/oriole-edge-web"]
