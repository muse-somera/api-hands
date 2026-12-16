<?php
/**
 * Plugin Name:       API Hands — Bearer Key Auth for the REST API
 * Plugin URI:        https://thealtmannetwork.com/
 * Description:       Adds one static Bearer API key per WordPress user for REST API authentication. Keys are generated with random_bytes, shown exactly once, and stored only as SHA-256 hashes in user meta. Authentication resolves through the standard determine_current_user filter and carries the key owner's own capabilities — nothing more. The plugin authenticates only when a key is presented; it never restricts anonymous REST access.
 * Version:           0.1.2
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
		$headers = apache_request_headers();
		if ( isset( $headers['Authorization'] ) ) {
			$header = sanitize_text_field( $headers['Authorization'] );
		}
	}

	if ( stripos( $header, 'Bearer ' ) === 0 ) {
		return trim( substr( $header, 7 ) );
	}

	return '';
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
 * Authenticate a REST (or any) request carrying one of this plugin's keys.
 * Pass-through in every other case: if another method already resolved a
 * user, or no hands_ token was presented, the request is left untouched —
 * anonymous access stays exactly as WordPress core leaves it.
 */
function api_hands_determine_current_user( $user_id ) {
	if ( $user_id ) {
		return $user_id;
	}

	$token = api_hands_bearer_token();

	if ( '' === $token || 0 !== strpos( $token, API_HANDS_PREFIX ) ) {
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
 * The profile-page section: key status, one-time display of a new key,
 * and the generate / revoke action links.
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
	// links, e.g. trash/delete.)
	$generate_url = wp_nonce_url( admin_url( 'admin-post.php?action=api_hands_generate&user_id=' . $profile_user->ID ), 'api_hands_generate' );
	$revoke_url   = wp_nonce_url( admin_url( 'admin-post.php?action=api_hands_revoke&user_id=' . $profile_user->ID ), 'api_hands_revoke' );

	// One-time display: a key generated moments ago rides a 120-second
	// transient keyed to its owner; showing it deletes it.
	$new_key = get_transient( 'api_hands_new_' . $profile_user->ID );
	if ( false !== $new_key ) {
		delete_transient( 'api_hands_new_' . $profile_user->ID );
		?>
		<div class="notice notice-success inline">
			<p><strong>New API key — copy it now. It will not be shown again:</strong></p>
			<p><code style="font-size:14px;"><?php echo esc_html( $new_key ); ?></code></p>
		</div>
		<?php
	}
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
							· created <?php echo esc_html( date_i18n( 'Y-m-d H:i', $created ) ); ?>
						<?php endif; ?>
						<?php if ( $used ) : ?>
							· last used <?php echo esc_html( date_i18n( 'Y-m-d H:i', $used ) ); ?>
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
 * Shared guard + redirect for the generate / revoke handlers.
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

	// Carry the raw key to its single display, then it is gone:
	// 120 seconds, keyed to the key's owner, deleted on first view.
	set_transient( 'api_hands_new_' . $user_id, $key, 120 );

	wp_safe_redirect( api_hands_profile_url( $user_id ) );
	exit;
}
add_action( 'admin_post_api_hands_generate', 'api_hands_handle_generate' );

function api_hands_handle_revoke() {
	check_admin_referer( 'api_hands_revoke' );
	$user_id = api_hands_target_user_or_die();

	api_hands_revoke_key( $user_id );
	delete_transient( 'api_hands_new_' . $user_id );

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

	// Also purge any pending one-time-display transients: each holds a raw
	// key, and no key material may survive uninstall.
	foreach ( get_users( array( 'fields' => 'ids' ) ) as $api_hands_user_id ) {
		delete_transient( 'api_hands_new_' . $api_hands_user_id );
	}
}
register_uninstall_hook( __FILE__, 'api_hands_uninstall' );
