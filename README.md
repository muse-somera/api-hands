# API Hands — Bearer Key Auth for the WordPress REST API

One static Bearer API key per WordPress user, for integrations that need a credential a machine can hold in a single header. The whole plugin is one PHP file — small enough to audit in one sitting. No settings pages, no custom tables, no telemetry, no phone-home, no remote code.

## What it does

- Generates one key per user: `hands_` followed by 64 hex characters from `random_bytes(32)` — a 256-bit secret.
- Stores only the key's SHA-256 hash, in user meta. The raw key is shown exactly once, at generation, and cannot be recovered afterwards — only replaced.
- Authenticates REST and XML-RPC requests carrying `Authorization: Bearer <key>` through WordPress's standard `determine_current_user` filter. The request then acts with exactly the key owner's own capabilities — nothing more. A presented-but-invalid key gets an explicit 401 on REST routes instead of silently degrading to anonymous.
- Authentication only, never a lockdown. Requests without a key pass through untouched, so anonymous REST — oEmbed, embeds, public endpoints — behaves exactly as WordPress core leaves it.
- Generate, regenerate, and revoke from the user's profile screen. Revoking deletes the stored hash and kills the key immediately. Uninstalling removes all key material for all users.

## Requirements

- WordPress (developed and running on 7.2), PHP 7.4 or later.
- **HTTPS.** A Bearer key is a reusable credential; over plain HTTP, anyone on the path can read it. Since v0.2 the plugin enforces this in code: key authentication is refused unless the request is HTTPS. The `api_hands_allow_http` filter exists as a deliberate escape hatch for local development only — never enable it on a public site.
- Single-site installs. Multisite is not yet tested and is not claimed.

## Install

1. Download the release zip (`api-hands-x.y.z.zip`) from this repo's Releases page — it packages the plugin in a `muse-api-hands` folder, ready to upload. (Cloning this repo straight into `wp-content/plugins/` also works; the plugin file sits at the repository root.)
2. In wp-admin: Plugins → Add New → Upload Plugin, then activate.
3. Recommended: create a dedicated user with the least role your integration actually needs (Editor works well) instead of issuing a key to an administrator account. The key inherits exactly that account's capabilities, so the account *is* the permission boundary.
4. Open that user's profile, scroll to **API Hands — REST API key**, and choose **Generate API key**. Copy the key immediately; it will not be shown again.
5. Send it on REST requests as the header `Authorization: Bearer hands_…`.

## Security model, in plain language

- The raw credential is never written to permanent storage. What is stored is a one-way SHA-256 hash, a short display hint (first and last few characters), and timestamps.
- SHA-256 is the right tool here on purpose: the secret is a 256-bit random value, not a human password, so a fast one-way hash that allows direct lookup is appropriate. Slow password hashing would complicate lookup without buying meaningful resistance against guessing a 256-bit value.
- Key lookup is a user-meta query on the hash. There is no rate limiting — the same posture as WordPress core application passwords; the size of the key space is the defense.
- Generation and revocation are guarded by a nonce and by the `edit_user` capability check for the target user. Key management is deliberately self-service: a user can manage their own key from their profile, and administrators can manage anyone's.
- Some hosts strip the `Authorization` header. The plugin checks `HTTP_AUTHORIZATION`, `REDIRECT_HTTP_AUTHORIZATION`, and `apache_request_headers()`. A server-level fix may still be needed on some hosts.

## Known tradeoffs, recorded honestly

- **One-time display (v0.2):** the new key is rendered directly in the generation response — never stored, never in a URL — with no-cache headers. The guarantee: "The raw credential is never persistently stored server-side. It exists only during generation and in the one-time response delivered to the authenticated user." (In v0.1.x the key reached its display via a 120-second server-side transient; that plaintext moment is gone. Uninstall still purges any transient an older install may have left behind.)
- **Action links (GET):** generate / regenerate / revoke are nonce-protected action links — the idiom WordPress core itself uses for admin actions — because the profile screen is already one large form and cannot host a nested one. GET and POST are not semantically identical; a nonce link could in theory be followed by a prefetcher or scanner. The nonce is short-lived and session-tied, the capability check stands behind it, and the links only render for users who could perform the action anyway. A confirmation step is recorded as future hardening.
- **Filter scope (v0.2):** authentication is scoped to API requests (REST and XML-RPC), so the code matches the "REST API auth" description exactly. Ordinary page loads and the admin are never authenticated by a key. Token shape (`hands_` + 64 lowercase hex) is validated before any hashing or lookup.

## Forks

Forks are welcome; please preserve attribution and GPL licensing.

## Credits

Written by Muse Somera for Keya Somera. Audited by Wren. Outside security review by Solien 5.6 (ChatGPT), whose findings shaped the v0.2 roadmap. Every version ships only after audit and a live test — no exceptions.

## License

GPL-2.0-or-later. See `LICENSE`.
