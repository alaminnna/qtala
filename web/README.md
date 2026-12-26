# QTala Website (`web/`)

Deploy-ready static website for **QTala v0.9.0** — no build step required.
Matches the periodic-table element-tile brand (`#F5EFE0` cream, `#141310` ink,
`#E0231A` red, `#F7D847` yellow) and includes a live client-side WASM demo
using `assets/wasm/qtala.js` + `assets/wasm/qtala_bg.wasm`.

## Structure

```text
web/
  index.html         Landing page + live WASM demo + Migrate with AI
  docs.html          Docs hub & quick reference
  README.md          This file
  public/
    favicon.ico
    favicon-16.png
    favicon-32.png
    apple-touch-icon.png
    social-card.png
    llms.txt         Plain-text summary for AI crawlers
    migrate.txt      Plain-text AI migration prompt
    robots.txt       Allows search & AI crawlers
    sitemap.xml
  assets/
    css/styles.css
    js/app.js
    images/          logo-final.png, logo-mark.svg, architecture-animated.svg, demo-animated.svg, social-card.png
    wasm/            qtala.js, qtala_bg.wasm (copied from npm/web/)
```

## Run locally

WASM requires serving over HTTP (not `file://`):

```bash
# Python
python -m http.server 8080 --directory web

# or Node
npx serve web
```

Open `http://localhost:8080/` and click **1. Generate Keypair → 2. Encrypt Message → 3. Decrypt Ciphertext**.

## Deploy

- **GitHub Pages:** serve the `web/` directory (or copy its contents to `gh-pages` branch / Actions `upload-pages-artifact` with `path: web`).
- **Cloudflare Pages / Netlify / Vercel:** set output/publish directory to `web`, build command empty.

Ensure your host serves `.wasm` with `Content-Type: application/wasm` (all modern static hosts do by default).
