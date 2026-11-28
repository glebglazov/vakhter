# MCP tools and HTTP routes share one policy

The tool gateway takes calls as MCP tools and as HTTP, and both go through the same policy check. MCP gives agents typed operations that are easy to write rules for. HTTP serves your CLIs and scripts. One check means that one rule covers an operation on both paths.

## Considered Options

- MCP only: the smallest surface, but your CLIs and scripts stay outside the tool gateway.
- HTTP only: the shape of zavod's LLM Gateway, but rules on method and path are coarse for GraphQL APIs.
