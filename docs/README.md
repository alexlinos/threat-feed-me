# Threat Feed Me!

Static marketing page served at https://threatfeedme.app via GitHub Pages
(Settings → Pages → Source: `main` branch, `/docs` folder).

Self-contained: `index.html`, `minemeld.html`, `graylog.html` and `opencti.html`, `robots.txt` and
`sitemap.xml`, plus the brand assets in `assets/` (copied from the repo-root
`assets/`). No build step, no dependencies, no backend.

`CNAME` holds the custom domain; GitHub Pages reads it, so don't delete it. The
domain's DNS points at GitHub Pages (four A records, and `www` as a CNAME to the
Pages host), and Pages issues the HTTPS certificate. Don't turn on URL forwarding
for the domain at the registrar: GitHub redirects its own address to the domain,
so forwarding back would loop. Canonical links, social tags and the sitemap use
`https://threatfeedme.app/`.
See the repo README for the product itself.
