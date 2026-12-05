# Release notes

What the application does is listed in [docs/features.md](docs/features.md). These notes say only what changed in each release; the detailed notes up to 0.9.0 are in [docs/history.md](docs/history.md).

## Unreleased

### Added

- Settings → Application settings: an admin changes the retention, upload limit, time limit, kept captures, tshark, mergecap and opencode paths, GeoIP folder, health check paths, client IP and request ID headers and the JSON activity log online. A saved value wins over the environment and takes effect without a restart; each row shows the value in effect and where it comes from. The values are kept encrypted in the data folder and every change is logged.

### Changed

- Trend finds one address such as `/api/item/87` as well as a URL shape such as `/api/item/{id}`. Choosing a capture lists that URL's requests in it, slowest first, and the links open Inspect filtered to the URL.
- A URL filter that is a URL shape or one whole address of the capture matches only it, so `/api/item/8` no longer lists `/api/item/80`; other text still matches any address that contains it.
- The activity log says who did what, on what, from where, when and how it ended: user, role and group, address, browser, method and path, the capture's file name or the user, group or setting changed, and done, refused or failed. Opened and compared captures, API reads, finished analyses and refused requests are logged too.
- The Activity log page filters by user, event, outcome and text and downloads the lines as CSV. `PCAP_ANALYZER_AUDIT_STDOUT=1` prints each line as JSON for a log collector.
- Settings → AI refuses a model whose provider is not defined in the configuration and names the providers that are; opencode cannot use such a model and no request reaches it. `OPENCODE_CONFIG` is described in the install guide.
- The interface has the Heap Analyzer's look: the dark side menu is replaced by a light top bar, the views of a capture are tabs under it, and Settings and the signed-in user are drop-down menus. The recent captures stay on the Captures page.

## 0.9.0 (2026-11-30)

### Added

- [docs/features.md](docs/features.md): every feature of both editions in one document, in place of long release notes.
- Users, groups and roles with local or LDAP sign-in, groups that keep captures apart, and a sign-in page with sign-out.
- Encryption of every file in the data folder (AES-256-GCM per file, RSA-2048 key wrapping, a master key sealed by the setup admin's password), with a notice when a file was changed.
- An encrypted activity log and retention counted from the last view.
- NetScaler traces, several TLS key logs, HTTP/2 flow control, stream resets and GOAWAY, PROXY protocol, the original client from forwarded headers, Envoy's upstream time, health checks and retries, mutual TLS and certificate chains.
- Compare at two points with clock drift taken out.
- Inspect traffic: each URL over time, the most called flows and the slowest requests filtered by text, status and duration.
- Delete all on the captures list removes every capture the user may delete, after asking to confirm.
- Settings → AI for the AI tool and its model, with privacy masking and follow-up questions; the AI analysis is a preview until 1.0.0.

### Changed

- The project has two repositories: this one for the Python edition, with its Docker, Kubernetes and Linux installs, and [tcpdump-ai-analyzer-java-war](https://github.com/maerdogan/tcpdump-ai-analyzer-java-war) for the Java edition. The separate Linux, Docker and Kubernetes repositories are no longer kept, and the heap dump analyzer lives on as an application of its own.
- A new look with the PCAP Analyzer logo, a dark side menu and explanations laid out over the page.
- Display filters are picked from a list of presets rather than typed.
- Passwords need at least 12 characters, and the first sign-in is admin / admin followed by the master key.
- The container image is built on Wolfi (`cgr.dev/chainguard/wolfi-base`, pinned by digest) in two steps, and the final image has no pip and no build tools. The Linux bundle no longer ships pip either, and lists its Alpine tshark packages in `runtime/tshark/PACKAGES` for vulnerability checks.
- Every answer also sends `X-Frame-Options`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy` and `X-Permitted-Cross-Domain-Policies`.
- The Kubernetes manifests and the Helm chart run the pod with group 10001 as well as user 10001.
