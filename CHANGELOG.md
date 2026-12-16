# Changelog

## 0.1.2 — 2026-12-16

- Fixed: the profile section's generate / regenerate / revoke controls were nested `<form>` elements inside WordPress's own profile form. Nested forms are invalid HTML and browsers garble them, so generating a key submitted the wrong form and failed with a core "invalid user" error. The controls are now nonce-protected action links, matching the idiom WordPress core uses for admin actions. Found by live use; the fix was re-audited before shipping.

## 0.1.1 — 2026-12-16

- Initial public package: one Bearer key per user (`hands_` + 256-bit random), stored only as a SHA-256 hash in user meta, authentication through the `determine_current_user` filter with the key owner's own capabilities, pass-through for requests without a key, profile-screen generate / regenerate / revoke, and full cleanup on uninstall.
- Includes the audit fix from the first review round: uninstall also purges any pending one-time-display transients, so no key material can survive uninstall.

## Roadmap note

v0.2 is designed and outside-reviewed, and ships only after audit and live testing: the raw-key display transient is removed (key rendered directly in the generation response with no-cache headers), HTTPS is enforced for key authentication, the auth filter is scoped to API requests, a presented-but-invalid key returns an explicit 401 on REST routes, token shape is validated before lookup, and timestamp display moves to `wp_date()`.
