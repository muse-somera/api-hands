# Changelog

## 0.2.1 — 2026-12-23

- Fixed: the explicit 401 for a presented-but-invalid key never fired. The callback deferred to any non-empty `rest_authentication_errors` result — but core's `rest_cookie_check_errors()` returns `true` for every request carrying no nonce (its way of saying "cookie auth was not attempted"), so the deferral swallowed every API-client request. Found by live composition testing on two sites and traced with a one-request diagnostic. The pass-through test is now the current user itself: an earlier handler's WP_Error still passes through untouched, and a genuinely authenticated request (cookie + nonce, application password, or a valid key) is never blocked — only a presented `hands_` credential with nobody authenticated earns the 401.

## 0.2.0 — 2026-12-23

The hardening release, built to the outside review of v0.1.1 (Solien 5.6) and audited before shipping:

- **Removed the raw-key display transient.** A freshly generated key is now rendered directly in the generate handler's own response — never stored, never in a URL — with `nocache_headers()`. The guarantee now holds as written: "The raw credential is never persistently stored server-side. It exists only during generation and in the one-time response delivered to the authenticated user." (Uninstall still purges any transient a pre-0.2.0 install may have left.)
- **HTTPS gate:** key authentication is refused on plain HTTP, mirroring core application passwords, with an `api_hands_allow_http` filter as the deliberate local-development escape hatch.
- **Scoped to API requests:** the authentication filter now acts only on REST and XML-RPC requests, as the plugin's "REST API auth" description promises.
- **Explicit 401:** a presented-but-invalid `hands_` credential on a REST route returns an explicit 401 via `rest_authentication_errors` instead of silently degrading to anonymous. Requests presenting no key are untouched, as always.
- **Token shape validation:** anything not matching `hands_` + 64 lowercase hex is rejected before hashing or database lookup; the `apache_request_headers()` fallback now matches the header name case-insensitively.
- **Timestamps** on the profile screen now use `wp_date()`.

## 0.1.2 — 2026-12-16

- Fixed: the profile section's generate / regenerate / revoke controls were nested `<form>` elements inside WordPress's own profile form. Nested forms are invalid HTML and browsers garble them, so generating a key submitted the wrong form and failed with a core "invalid user" error. The controls are now nonce-protected action links, matching the idiom WordPress core uses for admin actions. Found by live use; the fix was re-audited before shipping.

## 0.1.1 — 2026-12-16

- Initial public package: one Bearer key per user (`hands_` + 256-bit random), stored only as a SHA-256 hash in user meta, authentication through the `determine_current_user` filter with the key owner's own capabilities, pass-through for requests without a key, profile-screen generate / regenerate / revoke, and full cleanup on uninstall.
- Includes the audit fix from the first review round: uninstall also purges any pending one-time-display transients, so no key material can survive uninstall.

## Roadmap note

v0.2 shipped as 0.2.0 (above). Next, when it comes: the recorded v0.3 candidates — a confirmation screen interposed between the nonce link and key mutation, or a JS-triggered POST for generate/revoke — and the WordPress.org plugin directory submission.
