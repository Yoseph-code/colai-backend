FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /colai-auth .

FROM alpine:3.20
RUN adduser -D colai && mkdir -p /data && chown colai /data
USER colai
ENV COLAI_ADDR=:8080 COLAI_DATA=/data/colai-auth.json
EXPOSE 8080
COPY --from=build /colai-auth /colai-auth
ENTRYPOINT ["/colai-auth"]
