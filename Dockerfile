# ---------- usque 内核构建 ----------
# 构建参数(通过 docker build --build-arg 传入):
#   USQUE_REPO  git 仓库地址,默认官方仓库
#   USQUE_REF   分支/tag/commit,默认 HEAD
# 注意:宿主 shell 的 export 环境变量进不了构建,必须用 --build-arg
ARG USQUE_REPO=https://github.com/Diniboy1123/usque
ARG USQUE_REF=HEAD
FROM golang:alpine AS usque-build
ARG USQUE_REPO
ARG USQUE_REF
ENV GOTOOLCHAIN=auto
RUN apk add --no-cache git \
    && echo ">>> 从 ${USQUE_REPO}@${USQUE_REF} 拉取 usque(depth=1)" \
    && git clone --depth 1 "${USQUE_REPO}" /usque-src \
    && cd /usque-src \
    && git fetch --depth 1 origin "${USQUE_REF}" \
    && git checkout FETCH_HEAD \
    && CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/usque .

# ---------- usque-admin 构建 ----------
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/usque-admin ./cmd/server

# ---------- 运行 ----------
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=usque-build /out/usque /usr/local/bin/usque
COPY --from=build /out/usque-admin /usr/local/bin/usque-admin
ENV USQUE_ADMIN_DATA=/data USQUE_ADMIN_LISTEN=0.0.0.0:8080
VOLUME /data
# 管理服务作为 PID 1,配合 shutdown_policy=stop 实现容器停止即全停
ENTRYPOINT ["/usr/local/bin/usque-admin"]
