<?php
/**
 * Plugin Name:       API Hands — Bearer Key Auth for the REST API
 * Plugin URI:        https://github.com/muse-somera/api-hands
 * Description:       Adds one static Bearer API key per WordPress user for REST API authentication. Keys are generated with random_bytes, shown exactly once, and stored only as SHA-256 hashes in user meta. The raw credential is never persistently stored server-side; it exists only during generation and in the one-time response delivered to the authenticated user. Authentication resolves through the standard determine_current_user filter and carries the key owner's own capabilities — nothing more. The plugin authenticates only when a key is presented; it never restricts anonymous REST access.
 * Version:           0.2.1
 * Author:            Muse Somera, for Keya Somera
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       api-hands
 * Requires PHP:      7.4
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'API_HANDS_META_HASH', '_api_hands_key_hash' );
define( 'API_HANDS_META_HINT', '_api_hands_key_hint' );
define( 'API_HANDS_META_CREATED', '_api_hands_key_created' );
define( 'API_HANDS_META_LASTUSED', '_api_hands_key_last_used' );
define( 'API_HANDS_PREFIX', 'hands_' );

/**
 * Extract the Bearer token from the Authorization header, if one is present.
 * Returns an empty string when no Bearer credential was sent.
 */
function api_hands_bearer_token() {
	$header = '';

	if ( isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
		$header = sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) );
	} elseif ( isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
		$header = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
	} elseif ( function_exists( 'apache_request_headers' ) ) {
		// Header names are case-insensitive; hosts and SAPIs vary the case.
		foreach ( apache_request_headers() as $name => $value ) {
			if ( 0 === strcasecmp( $name, 'Authorization' ) ) {
				$header = sanitize_text_field( $value );
				break;
			}
		}
	}

	if ( stripos( $header, 'Bearer ' ) === 0 ) {
		return trim( substr( $header, 7 ) );
	}

	return '';
}

/**
 * A presented token is one of ours only if it has the exact key shape:
 * the hands_ prefix followed by 64 lowercase hex characters (32 bytes).
 * Anything else is rejected before any hashing or database lookup.
 */
function api_hands_token_shape_ok( $token ) {
	return (bool) preg_match( '/^hands_[0-9a-f]{64}$/', $token );
}

/**
 * Key authentication only happens over HTTPS, mirroring core application
 * passwords' posture. The api_hands_allow_http filter is the deliberate
 * escape hatch for local development only.
 */
function api_hands_transport_ok() {
	if ( is_ssl() ) {
		return true;
	}
	return (bool) apply_filters( 'api_hands_allow_http', false );
}

/**
 * This plugin authenticates API requests only — REST and XML-RPC — the
 * way core application passwords are scoped. It never touches ordinary
 * page loads or the admin.
 */
function api_hands_is_api_request() {
	return ( defined( 'REST_REQUEST' ) && REST_REQUEST )
		|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );
}

/**
 * Find the user a presented token belongs to.
 * The token itself is never stored; we look up its SHA-256 hash.
 * Returns a user ID, or 0 when the token matches no key.
 */
function api_hands_user_id_for_token( $token ) {
	$hash = hash( 'sha256', $token );

	$users = get_users(
		array(
			'meta_key'   => API_HANDS_META_HASH, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
			'meta_value' => $hash, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
			'number'     => 1,
			'fields'     => 'ids',
		)
	);

	if ( empty( $users ) ) {
		return 0;
	}

	return (int) $users[0];
}

/**
 * Authenticate an API request carrying one of this plugin's keys.
 * Pass-through in every other case: if another method already resolved a
 * user, the request is not an API request, the transport is not HTTPS,
 * or no well-formed hands_ token was presented, the request is left
 * untouched — anonymous access stays exactly as WordPress core leaves it.
 */
function api_hands_determine_current_user( $user_id ) {
	if ( $user_id ) {
		return $user_id;
	}

	if ( ! api_hands_is_api_request() || ! api_hands_transport_ok() ) {
		return $user_id;
	}

	$token = api_hands_bearer_token();

	if ( '' === $token || ! api_hands_token_shape_ok( $token ) ) {
		return $user_id;
	}

	$found = api_hands_user_id_for_token( $token );

	if ( ! $found ) {
		return $user_id;
	}

	// Record last use, throttled to one write per hour per key.
	$last = (int) get_user_meta( $found, API_HANDS_META_LASTUSED, true );
	if ( time() - $last > HOUR_IN_SECONDS ) {
		update_user_meta( $found, API_HANDS_META_LASTUSED, time() );
	}

	return $found;
}
add_filter( 'determine_current_user', 'api_hands_determine_current_user', 20 );

/**
 * A presented-but-invalid hands_ credential gets an explicit 401 instead
 * of silently degrading to anonymous. Requests that present no hands_
 * credential, or that another method already authenticated, pass through
 * untouched — this stays an auth plugin, never a lockdown.
 */
function api_hands_rest_authentication_errors( $result ) {
	if ( is_wp_error( $result ) ) {
		return $result;
	}

	// The pass-through test is the current user, NOT the incoming $result.
	// Core's rest_cookie_check_errors() returns true for every request
	// that carries no nonce — its way of saying "cookie auth was not
	// attempted" — so a non-empty $result does not mean anyone actually
	// authenticated. Only a set current user proves that.
	if ( get_current_user_id() ) {
		return $result;
	}

	$token = api_hands_bearer_token();

	if ( '' === $token || 0 !== strpos( $token, API_HANDS_PREFIX ) ) {
		return $result;
	}

	// A hands_ credential was presented and nobody authenticated: the
	// credential was malformed, unknown, revoked, or refused (e.g.
	// plain HTTP) — say so plainly.

	return new WP_Error(
		'api_hands_invalid_key',
		__( 'The API Hands key presented is not valid.', 'api-hands' ),
		array( 'status' => 401 )
	);
}
// Priority 101: deliberately AFTER core's rest_cookie_check_errors (100),
// so cookie + nonce authentication is fully resolved before we judge a
// presented hands_ credential. The callback's real pass-through test is
// get_current_user_id() — core returns true from that check for every
// nonce-less request, authenticated or not, so $result alone proves
// nothing. An invalid key must never block a valid other authentication
// method (the pass-through posture).
add_filter( 'rest_authentication_errors', 'api_hands_rest_authentication_errors', 101 );

/**
 * Generate a fresh key for a user. The raw key exists only in this return
 * value (for its one-time display) — only its hash, a display hint, and
 * timestamps are stored.
 */
function api_hands_generate_key( $user_id ) {
	$key = API_HANDS_PREFIX . bin2hex( random_bytes( 32 ) );

	update_user_meta( $user_id, API_HANDS_META_HASH, hash( 'sha256', $key ) );
	update_user_meta( $user_id, API_HANDS_META_HINT, substr( $key, 0, 10 ) . '…' . substr( $key, -4 ) );
	update_user_meta( $user_id, API_HANDS_META_CREATED, time() );
	delete_user_meta( $user_id, API_HANDS_META_LASTUSED );

	return $key;
}

/**
 * Revoke a user's key immediately and completely.
 */
function api_hands_revoke_key( $user_id ) {
	delete_user_meta( $user_id, API_HANDS_META_HASH );
	delete_user_meta( $user_id, API_HANDS_META_HINT );
	delete_user_meta( $user_id, API_HANDS_META_CREATED );
	delete_user_meta( $user_id, API_HANDS_META_LASTUSED );
}

/**
 * The profile-page section: key status and the generate / revoke action
 * links. (Since 0.2.0 a freshly generated key is displayed by the generate
 * handler's own response — nothing is stored to carry it here.)
 */
function api_hands_profile_section( $profile_user ) {
	if ( ! current_user_can( 'edit_user', $profile_user->ID ) ) {
		return;
	}

	$hash    = get_user_meta( $profile_user->ID, API_HANDS_META_HASH, true );
	$hint    = get_user_meta( $profile_user->ID, API_HANDS_META_HINT, true );
	$created = (int) get_user_meta( $profile_user->ID, API_HANDS_META_CREATED, true );
	$used    = (int) get_user_meta( $profile_user->ID, API_HANDS_META_LASTUSED, true );

	// Actions are nonce-protected links, NOT forms: the profile screen is
	// already one big form, and a nested <form> is invalid HTML that
	// browsers garble — the v0.1.0/0.1.1 form buttons submitted the wrong
	// form. (Fixed in 0.1.2; the pattern matches core's own admin action
	// links, e.g. trash/delete. The GET side-effect tradeoff is recorded
	// in the spec; confirmation/POST hardening is future work.)
	$generate_url = wp_nonce_url( admin_url( 'admin-post.php?action=api_hands_generate&user_id=' . $profile_user->ID ), 'api_hands_generate' );
	$revoke_url   = wp_nonce_url( admin_url( 'admin-post.php?action=api_hands_revoke&user_id=' . $profile_user->ID ), 'api_hands_revoke' );
	?>
	<h2>API Hands — REST API key</h2>
	<table class="form-table" role="presentation">
		<tr>
			<th>Key status</th>
			<td>
				<?php if ( $hash ) : ?>
					<p>
						Active key <code><?php echo esc_html( $hint ); ?></code>
						<?php if ( $created ) : ?>
							· created <?php echo esc_html( wp_date( 'Y-m-d H:i', $created ) ); ?>
						<?php endif; ?>
						<?php if ( $used ) : ?>
							· last used <?php echo esc_html( wp_date( 'Y-m-d H:i', $used ) ); ?>
						<?php else : ?>
							· not used yet
						<?php endif; ?>
					</p>
					<p>
						<a class="button" href="<?php echo esc_url( $generate_url ); ?>">Regenerate key</a>
						<a class="button" href="<?php echo esc_url( $revoke_url ); ?>">Revoke key</a>
					</p>
					<p class="description">Regenerating replaces the old key immediately. Revoking deletes it. Either way, only the hash was ever stored — the key itself cannot be recovered, only replaced.</p>
				<?php else : ?>
					<p>No API key for this user.</p>
					<p><a class="button button-primary" href="<?php echo esc_url( $generate_url ); ?>">Generate API key</a></p>
					<p class="description">The key authenticates REST API requests as this user, with exactly this user's capabilities. It is shown once, at generation, and stored only as a hash.</p>
				<?php endif; ?>
			</td>
		</tr>
	</table>
	<?php
}
add_action( 'show_user_profile', 'api_hands_profile_section' );
add_action( 'edit_user_profile', 'api_hands_profile_section' );

/**
 * Shared guard for the generate / revoke handlers.
 */
function api_hands_target_user_or_die() {
	// Actions arrive as nonce-protected GET links (see the profile section),
	// so the target user comes from the request, POST or GET alike.
	$user_id = isset( $_REQUEST['user_id'] ) ? (int) $_REQUEST['user_id'] : 0;

	if ( ! $user_id || ! current_user_can( 'edit_user', $user_id ) ) {
		wp_die( esc_html__( 'You are not allowed to manage this user\'s API key.', 'api-hands' ) );
	}

	return $user_id;
}

function api_hands_profile_url( $user_id ) {
	if ( $user_id === get_current_user_id() ) {
		return admin_url( 'profile.php' );
	}
	return admin_url( 'user-edit.php?user_id=' . $user_id );
}

function api_hands_handle_generate() {
	check_admin_referer( 'api_hands_generate' );
	$user_id = api_hands_target_user_or_die();

	$key = api_hands_generate_key( $user_id );

	// The key is rendered directly in this response and nowhere else:
	// never stored, never in a URL or query string, and this response is
	// explicitly non-cacheable. Once this page is gone, the key is
	// unrecoverable — only its hash remains.
	nocache_headers();
	?>
	<!DOCTYPE html>
	<html lang="en">
	<head>
		<meta charset="utf-8">
		<title>Your new API Hands key</title>
		<style>
			body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; background: #f0f0f1; color: #1d2327; margin: 0; padding: 40px 16px; }
			.card { background: #fff; border: 1px solid #c3c4c7; max-width: 640px; margin: 0 auto; padding: 24px 28px; }
			code { font-size: 15px; word-break: break-all; background: #f6f7f7; padding: 8px 10px; display: block; }
			a.button { display: inline-block; margin-top: 16px; padding: 6px 14px; background: #2271b1; color: #fff; text-decoration: none; border-radius: 3px; }
		</style>
	</head>
	<body>
		<div class="card">
			<h1>New API key — copy it now</h1>
			<p><strong>It will not be shown again.</strong> The raw credential is never persistently stored server-side; it exists only during generation and in this one-time response. If you lose it, generate a new one — the old one is replaced the moment you do.</p>
			<code><?php echo esc_html( $key ); ?></code>
			<p><a class="button" href="<?php echo esc_url( api_hands_profile_url( $user_id ) ); ?>">Back to the profile</a></p>
		</div>
	</body>
	</html>
	<?php
	exit;
}
add_action( 'admin_post_api_hands_generate', 'api_hands_handle_generate' );

function api_hands_handle_revoke() {
	check_admin_referer( 'api_hands_revoke' );
	$user_id = api_hands_target_user_or_die();

	api_hands_revoke_key( $user_id );

	wp_safe_redirect( api_hands_profile_url( $user_id ) );
	exit;
}
add_action( 'admin_post_api_hands_revoke', 'api_hands_handle_revoke' );

/**
 * Uninstall: remove every trace — all key material for all users.
 */
function api_hands_uninstall() {
	foreach ( array( API_HANDS_META_HASH, API_HANDS_META_HINT, API_HANDS_META_CREATED, API_HANDS_META_LASTUSED ) as $meta_key ) {
		delete_metadata( 'user', 0, $meta_key, '', true );
	}

	// Legacy hygiene: versions before 0.2.0 carried a freshly generated
	// raw key in a 120-second transient. 0.2.0 never sets one, but purge
	// any a pre-0.2.0 install may have left behind — no key material may
	// survive uninstall.
	foreach ( get_users( array( 'fields' => 'ids' ) ) as $api_hands_user_id ) {
		delete_transient( 'api_hands_new_' . $api_hands_user_id );
	}
}
register_uninstall_hook( __FILE__, 'api_hands_uninstall' );
