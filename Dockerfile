FROM alpine:3.20
LABEL io.modelcontextprotocol.server.name="com.meridianpeakdigital/meridian-lint"
LABEL org.opencontainers.image.source="https://github.com/meridianpeakdigital/meridian-lint"
LABEL org.opencontainers.image.licenses="MIT"
RUN apk add --no-cache bash curl bind-tools grep sed python3 && adduser -D -u 10001 meridian
COPY --chown=meridian:meridian . /opt/meridian-cli
RUN ln -s /opt/meridian-cli/meridian-lint/meridian-lint /usr/local/bin/meridian-lint
USER meridian
WORKDIR /workspace
ENTRYPOINT ["meridian-lint"]
CMD ["scan", "."]
