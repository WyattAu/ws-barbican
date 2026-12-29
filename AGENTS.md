# AGENTS.md — ws-barbican

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-09 from engineering-standards/estate.yml.

**What this is**: ws-kit + JWT auth wrapper.

| Registry | |
|---|---|
| area | net |
| status | support |
| crates.io | `ws-barbican` |
| site | https://ws-barbican.wyattau.com/ |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- (repo-specific rules; what would break if an agent ignored them?)

## Known traps

- (lessons that cost real debugging time)
<!-- end hand-authored -->

## Where the truth lives

| Concern | File |
|---|---|
| Behavior requirements | `REQUIREMENTS.md` |
| Threat model | `THREAT-MODEL.md` |
| Pattern adoption record | `PATTERN_ADOPTION.md` |
| Crate manifest | `Cargo.toml` |
| Implementation | `src/` |
| History | `CHANGELOG.md` |
