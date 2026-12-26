# QTala — IDE prompt: update documents, push GitHub, publish npm

Paste this to your IDE AI with the QTala folder open.

You are finishing QTala v0.9.0 (maximum-security post-quantum encryption,
Rust + npm/WASM + Python). Diagrams are now CODE, not generated images:
Mermaid blocks (GitHub renders natively) + animated SVG
(assets/architecture-animated.svg, assets/demo-animated.svg).
Sources: docs/diagrams/*.mmd.

TASKS
1. Verify docs: README.md, docs/*.md — every Mermaid block valid, animated
   SVG paths correct, no broken image links, cover/logo/poster intact.
   Preview on GitHub after push and confirm Mermaid + SVG animation render.
2. Keep honest numbers: QTala measured single-run shared VM (encrypt ~3.8 ms,
   decrypt ~87 ms, session ~71,000 msg/sec, public key ~1,046,610 B,
   overhead 1,919 B); other schemes are typical/published ranges, labeled.
   Never claim "unbreakable" or "fastest". Version stays 0.9.0 (no external
   audit yet). Read IDE-CHECK-PROMPT.md for known limits.
3. Run cargo test --workspace, clippy, fmt --check. Stop and report if failing.
4. GitHub push to https://github.com/alaminnna/qtala (private, main):
   one commit "QTala v0.9.0 — maximum-security post-quantum encryption
   (Triple Seal)", respect .gitignore (no target/, pkg-*/), include assets
   cover/logo/poster + animated SVG + docs/diagrams. Ask before force-push.
   Report commit SHA and verify README renders.
5. npm publish from npm/ (name qtala, 0.9.0): npm view qtala first, verify
   Node round-trip keypair->encrypt->decrypt, then npm publish --access
   public. Owner logs in himself (npm login); never ask for tokens in chat.
   Verify with npm install qtala in a temp folder. Report package URL.
