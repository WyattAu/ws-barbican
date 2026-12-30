//! Attack-surface report generator for `ws-barbican`.
//!
//! The crate is an authentication bridge, not a router: its surface is
//! the set of token transports the [`BarbicanTokenExtractor`] serves for
//! the [`AuthenticatedWs`] upgrade gate, crossed with the validators.
//! The generator builds the entry-point inventory from those transports,
//! runs the X-1 unauthenticated matrix over it, derives blast-radius
//! reads from the exposure graph (the `sec-inventory` bridge), and
//! reads minimum attack paths over a modeled deployment graph
//! (`sec-graph`).
//!
//! Regenerate the committed artifact:
//!
//! ```sh
//! cargo run --example security_surface -- --write
//! ```
//!
//! The drift gate in `tests/security_surface.rs` fails when
//! `docs/SECURITY-SURFACE.md` no longer matches the rendered report.
//!
//! # Extraction assumptions
//!
//! - A1 (surface identity): the bridge serves any ws route the host
//!   mounts, so the inventory records ONE entry point — the
//!   authenticated upgrade at `WS /{ws-path}` — reachable over three
//!   token channels. The channels are anchored to `src/extractor.rs`;
//!   the generator fails when the source anchors no longer match
//!   ([`SOURCE_ANCHORS`]), so the report cannot drift from the code
//!   silently.
//! - A2 (auth): every transport terminates at the same
//!   `AuthenticatedWs` gate, which authenticates the upgrade before
//!   `on_upgrade`; all entry points are [`AuthKind::Required`] and
//!   internet-facing (the upgrade endpoint is the internet surface).
//! - A3 (route identity): routes are canonicalized by
//!   `sec_inventory::normalize_route`, so `/{ws-path}` reads as
//!   `/{param}`.
//! - A4 (deployment graph): the modeled attack graph is a hand-maintained
//!   map of the bridge topology (internet → upgrade gate → transports →
//!   validators → key material → sockets). It is reviewed with the
//!   report; the transport half is anchored, the topology half is
//!   declared.

use std::path::{Path, PathBuf};

use sec_graph::{EdgeKind, NodeKind, TrustGraph, TypedEdge};
use sec_inventory::{
    exposure_graph, normalize_route, AuthKind, EntryPoint, Inventory, Method, SourceKind,
    UnauthenticatedMatrix,
};

/// sec-kit release this report is generated against (pinned `=0.1.0`
/// in `Cargo.toml`).
const SEC_KIT_VERSION: &str = "0.1.0";

/// Source anchors: every entry must appear in the named source file, or
/// the generator fails — a stale anchor means the modeled surface no
/// longer matches the code.
const SOURCE_ANCHORS: &[(&str, &str)] = &[
    ("src/extractor.rs", "Authorization: Bearer"),
    ("src/extractor.rs", "\"token\""),
    ("src/extractor.rs", "\"access_token\""),
    ("src/extractor.rs", "\"session\""),
    ("src/validator.rs", "pub struct BarbicanValidator"),
    ("src/validator.rs", "pub struct MultiTokenValidator"),
    ("src/validator.rs", "ApiKeyStore"),
    ("src/handler.rs", "pub struct AuthenticatedWs"),
    ("src/handler.rs", "on_upgrade"),
];

/// Graph node indices for the modeled deployment topology.
mod nodes {
    /// The internet-facing WS upgrade surface.
    pub const INTERNET: usize = 0;
    /// The `AuthenticatedWs` upgrade gate.
    pub const UPGRADE_GATE: usize = 1;
    /// The `Authorization: Bearer` transport.
    pub const BEARER: usize = 2;
    /// The query-parameter transport (`?token=`, `?access_token=`).
    pub const QUERY: usize = 3;
    /// The `Cookie: session` transport.
    pub const COOKIE: usize = 4;
    /// The JWT validator (`BarbicanValidator` over `JwtService`).
    pub const JWT_VALIDATOR: usize = 5;
    /// The API-key store (`MultiTokenValidator` over `ApiKeyStore`).
    pub const API_KEY_STORE: usize = 6;
    /// The JWT signing key held by `barbican`.
    pub const JWT_KEY: usize = 7;
    /// An authenticated WebSocket session (the protected asset).
    pub const SESSION_SOCKET: usize = 8;
}

/// One token channel served by the extractor: name and the risk note.
struct Transport {
    /// Inventory label for the channel.
    name: &'static str,
    /// Why this channel is (or is not) a risk.
    note: &'static str,
}

/// The three token channels, in extractor order. They share one route —
/// the authenticated upgrade surface — so the inventory carries a single
/// entry point and the channels live here and in the modeled graph.
const TRANSPORTS: [Transport; 3] = [
    Transport {
        name: "bearer-header",
        note: "Authorization: Bearer header; the preferred channel — the token never enters URLs or logs",
    },
    Transport {
        name: "query-parameter",
        note: "query parameters `token` / `access_token`; the token can leak into access logs, referrer chains, and browser history — hosts should restrict this channel at the edge when possible",
    },
    Transport {
        name: "cookie",
        note: "Cookie `session`; HttpOnly cookies keep the token out of script reach, but widen CSRF surface for the handshake",
    },
];

/// Builds the entry-point inventory: the single authenticated WS
/// upgrade surface. The bridge serves any ws route the host mounts, so
/// the route is the canonical `/{ws-path}` shape (assumption A1); the
/// token channels are anchored to `src/extractor.rs` and expanded in
/// the transport notes and the modeled deployment graph.
fn inventory() -> Inventory {
    let mut inventory = Inventory::new();
    inventory.add(EntryPoint::new(
        "ws-upgrade",
        "/{ws-path}",
        &[Method::Any],
        AuthKind::Required,
        SourceKind::Static,
    ));
    inventory
}

/// Verifies the source anchors; returns the anchor failures, if any.
fn anchor_failures() -> Vec<String> {
    let mut failures = Vec::new();
    for (file, needle) in SOURCE_ANCHORS {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let Ok(source) = std::fs::read_to_string(&path) else {
            failures.push(format!("{file}: unreadable"));
            continue;
        };
        if !source.contains(needle) {
            failures.push(format!("{file}: anchor {needle:?} not found"));
        }
    }
    failures
}

/// The modeled deployment graph (assumption A4).
fn model_graph() -> Result<TrustGraph, String> {
    use nodes::*;

    let kinds = [
        NodeKind::EntryPoint, // INTERNET
        NodeKind::Service,    // UPGRADE_GATE
        NodeKind::Service,    // BEARER
        NodeKind::Service,    // QUERY
        NodeKind::Service,    // COOKIE
        NodeKind::Credential, // JWT_VALIDATOR
        NodeKind::Credential, // API_KEY_STORE
        NodeKind::Credential, // JWT_KEY
        NodeKind::Asset,      // SESSION_SOCKET
    ];
    // Weights are attack cost: higher is harder for the attacker.
    let edges = [
        TypedEdge::new(INTERNET, UPGRADE_GATE, EdgeKind::Exposure, 1),
        TypedEdge::new(UPGRADE_GATE, BEARER, EdgeKind::Dependency, 2),
        TypedEdge::new(UPGRADE_GATE, QUERY, EdgeKind::Dependency, 2),
        TypedEdge::new(UPGRADE_GATE, COOKIE, EdgeKind::Dependency, 2),
        TypedEdge::new(BEARER, JWT_VALIDATOR, EdgeKind::Trust, 4),
        TypedEdge::new(QUERY, JWT_VALIDATOR, EdgeKind::Trust, 4),
        TypedEdge::new(COOKIE, JWT_VALIDATOR, EdgeKind::Trust, 4),
        TypedEdge::new(QUERY, API_KEY_STORE, EdgeKind::Dependency, 6),
        TypedEdge::new(BEARER, API_KEY_STORE, EdgeKind::Dependency, 6),
        TypedEdge::new(COOKIE, API_KEY_STORE, EdgeKind::Dependency, 6),
        TypedEdge::new(JWT_VALIDATOR, JWT_KEY, EdgeKind::Trust, 8),
        TypedEdge::new(JWT_VALIDATOR, SESSION_SOCKET, EdgeKind::Exposure, 5),
        TypedEdge::new(API_KEY_STORE, SESSION_SOCKET, EdgeKind::Exposure, 5),
        TypedEdge::new(JWT_KEY, SESSION_SOCKET, EdgeKind::Escalation, 3),
    ];
    TrustGraph::new(&kinds, &edges).map_err(|error| format!("model graph: {error}"))
}

/// Renders the report; `Err` names the first drift failure.
pub fn render() -> Result<String, String> {
    let failures = anchor_failures();
    if !failures.is_empty() {
        return Err(format!("source anchors drifted: {}", failures.join("; ")));
    }
    let inventory = inventory();

    let mut out = String::new();
    out.push_str("# ws-barbican security surface\n\n");
    out.push_str(&format!(
        "Generated by `examples/security_surface.rs` against sec-kit \
         {SEC_KIT_VERSION}. Regenerate with `cargo run --example \
         security_surface -- --write`; the drift gate in \
         `tests/security_surface.rs` fails when this file no longer \
         matches the source anchors.\n\n"
    ));

    out.push_str("## Entry points (X-1 inventory)\n\n");
    out.push_str(
        "The bridge authenticates WebSocket upgrades before `on_upgrade`; \
                  the surface is one entry point — the authenticated upgrade — \
                  reachable over the three token channels below.\n\n",
    );
    out.push_str("| entry | route | methods | auth | source |\n");
    out.push_str("|---|---|---|---|---|\n");
    for entry in inventory.entries() {
        let methods = entry
            .methods()
            .iter()
            .map(|m| match m {
                Method::Get => "GET",
                Method::Head => "HEAD",
                Method::Post => "POST",
                Method::Put => "PUT",
                Method::Patch => "PATCH",
                Method::Delete => "DELETE",
                Method::Options => "OPTIONS",
                Method::Any => "ANY",
                Method::Trace => "TRACE",
                Method::Connect => "CONNECT",
                Method::Other(other) => other,
            })
            .collect::<Vec<_>>()
            .join(", ");
        let auth = match entry.auth() {
            AuthKind::Required => "required",
            AuthKind::None => "none",
            AuthKind::Optional => "optional",
            AuthKind::Unknown => "unknown",
        };
        out.push_str(&format!(
            "| {} | {} | {methods} | {auth} | static |\n",
            entry.name(),
            entry.route()
        ));
    }

    out.push_str("\n## Unauthenticated matrix (X-1)\n\n");
    let matrix = UnauthenticatedMatrix::cross(&inventory, |entry| {
        normalize_route(entry.route()) == normalize_route("/{ws-path}")
    });
    let mut findings = 0usize;
    for row in matrix.rows() {
        findings += row.findings().len();
        if row.findings().is_empty() {
            out.push_str(&format!(
                "- `{}` ({}) — authenticated; no findings.\n",
                row.entry().name(),
                if row.internet_facing() {
                    "internet-facing"
                } else {
                    "not internet-facing"
                }
            ));
        }
    }
    if findings == 0 {
        out.push_str(
            "\nNo unauthenticated findings: the upgrade gate rejects anonymous \
             handshakes on every transport.\n",
        );
    }

    out.push_str("\n## Token channels\n\n");
    for transport in &TRANSPORTS {
        out.push_str(&format!("- **{}** — {}\n", transport.name, transport.note));
    }

    out.push_str("\n## Exposure graph (bridge reads)\n\n");
    let exposure =
        exposure_graph(&inventory).map_err(|error| format!("exposure graph: {error}"))?;
    let total = exposure.graph().node_count();
    out.push_str(&format!(
        "The inventory bridges into a trust graph of {total} nodes; blast \
         radius from each entry point:\n\n"
    ));
    out.push_str("| entry | blast radius | fraction |\n|---|---|---|\n");
    for (index, entry) in entry_nodes(&exposure, &inventory) {
        let reach = exposure.blast_radius(index);
        let fraction = reach
            .fraction()
            .map_or_else(|| "n/a".to_string(), |f| format!("{f:.2}"));
        out.push_str(&format!(
            "| {} | {} of {total} | {fraction} |\n",
            entry.name(),
            reach.count()
        ));
    }

    out.push_str("\n## Modeled deployment graph (A4)\n\n");
    let graph = model_graph()?;
    out.push_str(
        "internet → `AuthenticatedWs` gate → {bearer, query, cookie} \
         transports → JWT validator → {JWT key, socket}; multi-token \
         validator → API-key store → socket. Weights are attack cost \
         (higher is harder).\n\n",
    );

    out.push_str("### Minimum attack paths\n\n");
    use nodes::*;
    let targets = [
        (JWT_KEY, "JWT signing key"),
        (SESSION_SOCKET, "authenticated socket"),
    ];
    for (target, label) in targets {
        match graph.min_attack_path(&[INTERNET], &[target]) {
            Some(path) => out.push_str(&format!(
                "- internet → **{label}**: cost {}, {} hops over {} nodes\n",
                path.cost(),
                path.hops(),
                path.graph_nodes()
            )),
            None => out.push_str(&format!("- internet → **{label}**: no path\n")),
        }
    }

    out.push_str("\n### Escalation surface\n\n");
    let escalation = graph.escalation_surface(&[INTERNET]);
    out.push_str(&format!(
        "From the internet surface, {count} of {total} nodes are reachable \
         through escalation edges.\n\n",
        count = escalation.count(),
        total = graph.node_count()
    ));

    out.push_str("### Common-cause blast radius\n\n");
    let common = graph.common_cause(&[JWT_KEY]);
    out.push_str(&format!(
        "Compromise of the single JWT signing key reaches {count} of \
         {total} nodes; the key is the dominant common-cause failure.\n",
        count = common.count(),
        total = graph.node_count()
    ));

    Ok(out)
}

/// Pairs each inventory entry with its exposure-graph node index, in
/// inventory order.
fn entry_nodes<'a>(
    exposure: &sec_inventory::ExposureGraph,
    inventory: &'a Inventory,
) -> Vec<(usize, &'a sec_inventory::EntryPoint)> {
    inventory
        .entries()
        .iter()
        .filter_map(|entry| {
            exposure
                .entry_node(entry.route())
                .map(|index| (index, entry))
        })
        .collect()
}

/// Entry point: print the report, or write it with `--write`.
pub fn main() {
    let write = std::env::args().any(|arg| arg == "--write");
    let report = render().unwrap_or_else(|error| {
        eprintln!("security_surface: {error}");
        std::process::exit(1);
    });
    if write {
        let path = artifact_path();
        std::fs::create_dir_all(path.parent().unwrap_or(Path::new("."))).ok();
        std::fs::write(&path, &report).unwrap_or_else(|error| {
            eprintln!("security_surface: write {}: {error}", path.display());
            std::process::exit(1);
        });
        println!("wrote {}", path.display());
    } else {
        print!("{report}");
    }
}

/// The committed artifact path (repo-root `docs/`).
pub fn artifact_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/SECURITY-SURFACE.md")
}
