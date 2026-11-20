# Pattern adoption: ws-barbican

WebSocket authentication bridge over ws-kit and tokenkit. Declared per
`pattern-standards/references/adoption-format.md`.

| Pattern | Status | Evidence |
|---|---|---|
| P114 | adopted | src/validator.rs:17 (JWT validation delegated to tokenkit JwtService; MultiTokenValidator accepts JWT or API-key tokens) |
| T13 | partial | src/validator.rs:1 (validation is pure token-in/claims-out); src/handler.rs:1 (AuthenticatedWs extractor) is the upgrade shell |
