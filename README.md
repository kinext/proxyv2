# Privacy Reader Proxy

A flat-file, deploy-ready Node.js app that:

- Accepts a public `http://` or `https://` link.
- Fetches it server-side without forwarding the visitor's cookies.
- Removes scripts, forms, trackers, embeds, media, and active content.
- Rewrites public page links so users can continue in read-only mode.
- Provides DuckDuckGo Instant Answers for text queries.
- Blocks localhost, private networks, cloud metadata endpoints, non-web protocols, and unsafe redirects.

## Important limitations

This is a **read-only privacy reader**, not an anonymity guarantee, VPN, Tor replacement, login proxy, streaming proxy, or bypass tool. The destination website sees the server's IP address. Your hosting provider may retain logs.

DuckDuckGo's free Instant Answer API does **not** require an API key and is not a complete search-results API. For ordinary results, the interface provides a direct link to DuckDuckGo.

## Local run

```bash
npm install
npm start
```

Open `http://localhost:3000`.

## Deploy to Render

1. Put these files in the root of a GitHub repository. Do not place them inside additional folders.
2. In Render, choose **New > Blueprint**.
3. Connect the repository.
4. Render detects `render.yaml` and deploys the app.

## Environment variables

Copy `.env.example` values into your hosting provider if you want to override defaults. No DuckDuckGo API key is needed.
