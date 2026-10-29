ARG GOLANG_IMAGE=docker.m.daocloud.io/library/golang:1.22-alpine
ARG RUNTIME_IMAGE=docker.m.daocloud.io/library/alpine:3.20

FROM ${GOLANG_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -o /out/oriole-listener .

FROM ${RUNTIME_IMAGE}
RUN adduser -D -H oriole
USER oriole
COPY --from=build /out/oriole-listener /usr/local/bin/oriole-listener
EXPOSE 8083
ENTRYPOINT ["/usr/local/bin/oriole-listener"]
