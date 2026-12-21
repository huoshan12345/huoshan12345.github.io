# huoshan12345.github.io

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

Personal bilingual (English / 中文) blog built with [Hugo](https://gohugo.io/) and the [Blowfish](https://github.com/nunocoracao/blowfish) theme, hosted on GitHub Pages.

## Local Development

Clone with submodules and start the Hugo dev server:

```bash
git clone --recurse-submodules https://github.com/huoshan12345/huoshan12345.github.io.git
cd huoshan12345.github.io
hugo server -D
```

## Content Structure

- `content/en/posts/` — English posts
- `content/zh/posts/` — Chinese posts
- `themes/blowfish/` — active Hugo theme (Git submodule)
- `hugo.toml` — site configuration

## Deployment

Pushes to `main` trigger [.github/workflows/deploy.yml](.github/workflows/deploy.yml), which builds the site with `hugo --minify` (extended version) and publishes `./public` via GitHub Pages.

## License

Original site content and configuration are licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). Third-party themes under `themes/` remain governed by their own upstream licenses.
