# SecurSSL — SSL/TLS Certificate Analyzer

SecurSSL is a responsive web dashboard that inspects the TLS certificate presented by a hostname on port 443. Enter a domain or an HTTPS URL to see when its certificate expires, whether Node.js trusts it, and which protocol and cipher the connection negotiated.

## Features

- View the certificate common name, subject, issuer, validity dates in your local time zone, and days remaining.
- Track certificate expiry with a progress bar and status badges. **Expiring Soon** means 1–30 days remain, and **Expired** means zero or fewer days remain. **Valid** indicates more than 30 days remain. Trust warnings appear separately for issues such as a self-signed certificate or a hostname mismatch.
- Inspect public-key details, the signature algorithm when available, and the negotiated TLS version and cipher.
- Copy results as JSON, clear the current result, or rerun any of the last 10 unique checks from the history sidebar. Search history and the light or dark theme preference are stored in the browser.

## Tech stack and architecture

| Component | Implementation |
| --- | --- |
| Dashboard | HTML, CSS, and vanilla JavaScript in `index.html`, `style.css`, and `script.js` |
| HTTP server | Node.js and Express 4 in `server.js` |
| Certificate inspection | Node.js `tls` and `crypto.X509Certificate` |
| Persistence | Browser `localStorage` for search history and theme |

The browser calls `GET /api/check-ssl?domain=<hostname>`. The server extracts the hostname, opens a TLS connection with Server Name Indication (SNI), and returns the peer certificate details and connection metadata as JSON. It allows the handshake to complete when certificate authorization fails so the dashboard can display both the certificate and the trust warning.

## Install and run

1. Install Node.js 26 and npm.
2. Open a terminal in the project directory and install dependencies from the lockfile.

   ```sh
   npm ci
   ```

3. Start the server.

   ```sh
   npm start
   ```

4. Open [http://localhost:3000](http://localhost:3000).

`npm run dev` starts the same server and requires a manual restart after source changes.

## Configuration and demo access

Set the `PORT` environment variable before starting the server to override the default HTTP port of `3000`. Certificate checks require outbound DNS resolution and TCP access to port 443.

The dashboard and API are accessible without signing in. There is no database, authentication, or role system to configure. For a demo, run the app locally and enter a public test hostname. No demo account or credentials are needed.

## Testing

The project has no automated test script. With the server running, try these manual checks.

| Input or action | Expected result |
| --- | --- |
| `example.com` | Displays certificate dates, public-key information, and negotiated TLS details if the server can connect |
| `expired.badssl.com` | Shows **Expired** and a trust warning |
| `self-signed.badssl.com` or `untrusted-root.badssl.com` | Shows a trust warning regardless of the expiry badge |
| Run a successful check, reload, and select the hostname from history | Runs the check again |
| Toggle the theme, reload, and use **Copy Details** after a successful check | Preserves the theme and copies the certificate response as JSON |

## Limitations

- Checks always use port 443 and reflect a single TLS handshake from the server's network. Results depend on its DNS, connectivity, and trust store.
- The status badge measures time until expiry. Use the trust warning to assess certificate authorization.
- Signature algorithm display depends on support in the Node.js runtime.
- The API accepts unauthenticated requests and checks only public IP addresses returned by DNS. It has no built-in rate limiting. Before exposing the service publicly, apply rate limits and enforce outbound network restrictions at deployment.

## Developer

**Crafted by BakarCipher**

**LinkedIn:** [BakarCipher](https://www.linkedin.com/in/bakarcipher/)

© 2026 All Rights Reserved
