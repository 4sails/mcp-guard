FROM node:22-alpine

LABEL org.opencontainers.image.title="@4sails/mcp-guard" \
      org.opencontainers.image.description="Zero-dependency bidirectional MCP firewall, DLP proxy, ACL gate, and prompt-injection tripwire" \
      org.opencontainers.image.source="https://github.com/4sails/mcp-guard" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Zero npm runtime dependencies — copy only runtime ESM sources and schema
COPY --chown=node:node package.json mcp-guard.schema.json LICENSE ./
COPY --chown=node:node bin ./bin
COPY --chown=node:node src ./src

USER node

EXPOSE 8787 8788

ENTRYPOINT ["node", "/app/bin/mcp-guard.mjs"]
CMD ["--help"]
