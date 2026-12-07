<?php
declare(strict_types=1);
/**
 * Plugin Name:       AIM OAuth 2.0 PKCE & OIDC SSO
 * Description:       OAuth 2.0 PKCE, OIDC SSO with dual-mode Profile Context, flexible auth methods, 6-character random backdoor key, RS256 JWKS verification, Auto-Discovery, Tabbed Admin, Attribute Mapping, WooCommerce, and REST API Protection.
 * Version:           11.0.0
 * Author:            Advanced Ideas & Mechanics
 * Author URI:        https://advanced.im/products
 * License:           GPL v3 or later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       aim-oauth-oidc-sso
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit; // Exit if accessed directly
}

class AIM_OAuth_OIDC_SSO {

    private $group_general    = 'aim_oauth_group_general';
    private $group_endpoints  = 'aim_oauth_group_endpoints';
    private $group_attributes = 'aim_oauth_group_attributes';
    private $group_woo        = 'aim_oauth_group_woo';
    private $group_rest       = 'aim_oauth_group_rest';
    private $group_profile    = 'aim_oauth_group_profile';

    private static $rest_profile_context = null;
    private static $rest_profile_token   = null;
    private static $rest_profile_error   = null;

    public function __construct() {
        // Init Session for PKCE & state storage
        add_action( 'init', array( $this, 'init_session' ) );

        // Admin Menu & Settings
        add_action( 'admin_menu', array( $this, 'add_admin_menu' ) );
        add_action( 'admin_init', array( $this, 'register_settings' ) );

        // Plugin Action Links on Plugins List Screen
        add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( $this, 'add_plugin_action_links' ) );

        // AJAX Handlers for Auto-Discovery & Key Regeneration
        add_action( 'wp_ajax_aim_oauth_sso_discover_endpoints', array( $this, 'ajax_discover_endpoints' ) );
        add_action( 'wp_ajax_aim_oauth_regenerate_backdoor', array( $this, 'ajax_regenerate_backdoor' ) );

        // Intercept Standard & WooCommerce Login Requests
        add_action( 'login_init', array( $this, 'intercept_login_page' ) );
        add_action( 'template_redirect', array( $this, 'intercept_woocommerce_account_page' ) );

        // Render SSO Button on standard wp-login.php when forced redirect is OFF
        add_action( 'login_form', array( $this, 'render_wplogin_sso_button' ) );

        // WooCommerce SSO Button Rendering
        add_action( 'woocommerce_login_form_end', array( $this, 'render_woocommerce_sso_button' ) );
        add_action( 'woocommerce_before_customer_login_form', array( $this, 'render_woocommerce_sso_button' ) );

        // Handle OAuth Callback & Profile Context Callbacks
        add_action( 'init', array( $this, 'handle_oauth_callback' ) );
        add_action( 'init', array( $this, 'handle_profile_callback' ) );
        add_action( 'init', array( $this, 'handle_switch_profile' ) );

        // Avatar Resolution & Profile Switcher UI
        add_filter( 'pre_get_avatar_data', array( $this, 'filter_avatar_data' ), 10, 2 );
        add_action( 'admin_bar_menu', array( $this, 'add_admin_bar_profile_switcher' ), 100 );
        add_shortcode( 'aim_switch_profile', array( $this, 'render_switch_profile_shortcode' ) );

        // Handle Logout (late priority so other wp_logout hooks run before redirect)
        add_action( 'wp_logout', array( $this, 'handle_logout' ), 999, 1 );

        // REST API Protection Hooks
        add_filter( 'determine_current_user', array( $this, 'authenticate_rest_bearer_token' ), 20 );
        add_filter( 'rest_authentication_errors', array( $this, 'enforce_rest_api_protection' ) );
    }

    public function init_session() {
        if ( ! session_id() && ! headers_sent() ) {
            session_start();
        }
    }

    private function is_woocommerce_active() {
        return class_exists( 'WooCommerce' );
    }

    public static function generate_6char_random_key() {
        return wp_generate_password( 6, false, false );
    }

    public static function get_profile_api_url(): string {
        if ( defined( 'AIM_PROFILE_API_URL' ) && ! empty( AIM_PROFILE_API_URL ) ) {
            return untrailingslashit( esc_url_raw( (string) AIM_PROFILE_API_URL ) );
        }

        $env_url = getenv( 'AIM_PROFILE_API_URL' );
        if ( is_string( $env_url ) && '' !== trim( $env_url ) ) {
            return untrailingslashit( esc_url_raw( trim( $env_url ) ) );
        }

        return untrailingslashit( esc_url_raw( (string) get_option( 'aim_profile_api_url', '' ) ) );
    }

    public static function get_profile_hub_url(): string {
        if ( defined( 'AIM_PROFILE_HUB_URL' ) && ! empty( AIM_PROFILE_HUB_URL ) ) {
            return untrailingslashit( esc_url_raw( (string) AIM_PROFILE_HUB_URL ) );
        }

        $env_url = getenv( 'AIM_PROFILE_HUB_URL' );
        if ( is_string( $env_url ) && '' !== trim( $env_url ) ) {
            return untrailingslashit( esc_url_raw( trim( $env_url ) ) );
        }

        return untrailingslashit( esc_url_raw( (string) get_option( 'aim_profile_hub_url', '' ) ) );
    }

    public static function get_rest_profile_context(): ?array {
        return self::$rest_profile_context;
    }

    public function sanitize_profile_mode( $value ): string {
        $allowed = array( 'auto', 'userinfo_only', 'profile_app' );
        $value   = is_string( $value ) ? sanitize_key( $value ) : 'auto';
        return in_array( $value, $allowed, true ) ? $value : 'auto';
    }

    public function sanitize_base_url( $value ): string {
        if ( ! is_string( $value ) || '' === trim( $value ) ) {
            return '';
        }
        return untrailingslashit( esc_url_raw( trim( $value ) ) );
    }

    /* ==========================================================================
       1. PLUGIN ACTION LINKS & UNINSTALL CLEANUP
       ========================================================================== */

    public function add_plugin_action_links( $links ) {
        $settings_link = '<a href="' . esc_url( admin_url( 'options-general.php?page=aim-oauth-oidc-sso' ) ) . '">' . __( 'Settings', 'aim-oauth-oidc-sso' ) . '</a>';
        array_unshift( $links, $settings_link );
        return $links;
    }

    public static function on_uninstall() {
        $options = array(
            'aim_oauth_auth_method',
            'aim_oauth_enable_redirect',
            'aim_oauth_client_id',
            'aim_oauth_client_secret',
            'aim_oauth_scopes',
            'aim_oauth_backdoor_key',
            'aim_oauth_discovery_url',
            'aim_oauth_authorize_url',
            'aim_oauth_token_url',
            'aim_oauth_userinfo_url',
            'aim_oauth_jwks_url',
            'aim_oauth_attr_email',
            'aim_oauth_attr_username',
            'aim_oauth_attr_first_name',
            'aim_oauth_attr_last_name',
            'aim_oauth_attr_display_name',
            'aim_oauth_attr_avatar',
            'aim_oauth_default_role',
            'aim_oauth_woo_redirect_account',
            'aim_oauth_rest_protection_mode',
            'aim_profile_mode',
            'aim_profile_api_url',
            'aim_profile_hub_url',
        );

        foreach ( $options as $option ) {
            delete_option( $option );
        }

        global $wpdb;
        $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
                $wpdb->esc_like( '_transient_aim_oauth_jwks_' ) . '%',
                $wpdb->esc_like( '_transient_timeout_aim_oauth_jwks_' ) . '%',
                $wpdb->esc_like( '_transient_aim_profile_handoff_' ) . '%',
                $wpdb->esc_like( '_transient_timeout_aim_profile_handoff_' ) . '%'
            )
        );
    }

    /* ==========================================================================
       2. HELPER FUNCTIONS FOR CRYPTOGRAPHY & PKCE
       ========================================================================== */

    private function base64url_encode( $data ) {
        return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
    }

    private function base64url_decode( $data ) {
        return base64_decode( strtr( $data, '-_', '+/' ) . str_repeat( '=', ( 4 - strlen( $data ) % 4 ) % 4 ) );
    }

    private function generate_code_verifier() {
        return $this->base64url_encode( random_bytes( 64 ) );
    }

    private function generate_code_challenge( $verifier ) {
        $hash = hash( 'sha256', $verifier, true );
        return $this->base64url_encode( $hash );
    }

    private function asn1_integer( string $bytes ): string {
        $bytes = ltrim( $bytes, "\x00" );
        if ( '' === $bytes ) {
            $bytes = "\x00";
        }
        if ( ( ord( $bytes[0] ) & 0x80 ) !== 0 ) {
            $bytes = "\x00" . $bytes;
        }
        return pack( 'Ca*a*', 0x02, $this->asn1_length( strlen( $bytes ) ), $bytes );
    }

    private function jwk_to_pem( $n_b64, $e_b64 ) {
        $n = $this->base64url_decode( $n_b64 );
        $e = $this->base64url_decode( $e_b64 );

        $modulus  = $this->asn1_integer( $n );
        $exponent = $this->asn1_integer( $e );

        $sequence   = pack( 'Ca*a*', 0x30, $this->asn1_length( strlen( $modulus . $exponent ) ), $modulus . $exponent );
        $bit_string = pack( 'Ca*a*', 0x03, $this->asn1_length( strlen( $sequence ) + 1 ), "\x00" . $sequence );

        $rsa_oid = pack( 'H*', '300d06092a864886f70d0101010500' );
        $pub_key = pack( 'Ca*a*', 0x30, $this->asn1_length( strlen( $rsa_oid . $bit_string ) ), $rsa_oid . $bit_string );

        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $pub_key ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
    }

    private function asn1_length( $len ) {
        if ( $len < 128 ) {
            return chr( $len );
        }
        $data = ltrim( pack( 'N', $len ), "\x00" );
        return chr( 0x80 | strlen( $data ) ) . $data;
    }

    private function fetch_jwks( string $jwks_url, bool $bypass_cache = false ) {
        $cache_key = 'aim_oauth_jwks_' . substr( hash( 'sha256', $jwks_url ), 0, 32 );

        if ( ! $bypass_cache ) {
            $cached = get_transient( $cache_key );
            if ( is_array( $cached ) && ! empty( $cached['keys'] ) ) {
                return $cached;
            }
        }

        $response = wp_remote_get( $jwks_url, array( 'timeout' => 10 ) );
        if ( is_wp_error( $response ) ) {
            return new WP_Error( 'jwt_jwks_fetch_failed', 'Failed to fetch JWKS: ' . $response->get_error_message() );
        }

        $status_code = (int) wp_remote_retrieve_response_code( $response );
        if ( $status_code !== 200 ) {
            return new WP_Error( 'jwt_jwks_http_error', 'JWKS endpoint returned HTTP ' . $status_code . '.' );
        }

        $jwks_data = json_decode( wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $jwks_data ) || empty( $jwks_data['keys'] ) || ! is_array( $jwks_data['keys'] ) ) {
            return new WP_Error( 'jwt_jwks_invalid', 'Invalid or empty JWKS payload.' );
        }

        set_transient( $cache_key, $jwks_data, DAY_IN_SECONDS );
        return $jwks_data;
    }

    private function find_rsa_jwk_pem( array $jwks_data, string $kid ): ?string {
        if ( empty( $jwks_data['keys'] ) || ! is_array( $jwks_data['keys'] ) ) {
            return null;
        }

        foreach ( $jwks_data['keys'] as $key ) {
            if ( ! is_array( $key ) ) {
                continue;
            }
            if ( isset( $key['kid'] ) && hash_equals( (string) $key['kid'], $kid ) ) {
                if ( isset( $key['kty'] ) && $key['kty'] !== 'RSA' ) {
                    continue;
                }
                if ( ! empty( $key['n'] ) && ! empty( $key['e'] ) ) {
                    return $this->jwk_to_pem( (string) $key['n'], (string) $key['e'] );
                }
            }
        }

        return null;
    }

    private function verify_rs256_jwt( string $jwt, string $jwks_url, ?string $expected_iss = null, ?string $expected_aud = null ) {
        $parts = explode( '.', $jwt );
        if ( count( $parts ) !== 3 ) {
            return new WP_Error( 'jwt_malformed', 'Malformed JWT structure.' );
        }

        list( $header_b64, $payload_b64, $sig_b64 ) = $parts;

        $header  = json_decode( $this->base64url_decode( $header_b64 ), true );
        $payload = json_decode( $this->base64url_decode( $payload_b64 ), true );
        $sig     = $this->base64url_decode( $sig_b64 );

        if ( ! is_array( $header ) || ! is_array( $payload ) || false === $sig ) {
            return new WP_Error( 'jwt_decode_failed', 'Failed to decode JWT header or payload.' );
        }

        $now = time();
        if ( isset( $payload['exp'] ) && ( (int) $payload['exp'] + 60 ) < $now ) {
            return new WP_Error( 'jwt_expired', 'JWT has expired.' );
        }

        if ( isset( $payload['nbf'] ) && ( (int) $payload['nbf'] - 60 ) > $now ) {
            return new WP_Error( 'jwt_not_yet_valid', 'JWT is not yet valid.' );
        }

        if ( null !== $expected_iss && '' !== $expected_iss ) {
            $token_iss = isset( $payload['iss'] ) ? rtrim( (string) $payload['iss'], '/' ) : '';
            if ( '' === $token_iss || ! hash_equals( rtrim( $expected_iss, '/' ), $token_iss ) ) {
                return new WP_Error( 'jwt_invalid_iss', 'JWT issuer mismatch.' );
            }
        }

        if ( null !== $expected_aud && '' !== $expected_aud ) {
            $aud       = $payload['aud'] ?? null;
            $aud_match = false;
            if ( is_string( $aud ) ) {
                $aud_match = hash_equals( $expected_aud, $aud );
            } elseif ( is_array( $aud ) ) {
                foreach ( $aud as $aud_item ) {
                    if ( is_string( $aud_item ) && hash_equals( $expected_aud, $aud_item ) ) {
                        $aud_match = true;
                        break;
                    }
                }
            }
            if ( ! $aud_match ) {
                return new WP_Error( 'jwt_invalid_aud', 'JWT audience mismatch.' );
            }
        }

        if ( '' !== trim( $jwks_url ) ) {
            if ( empty( $header['alg'] ) || $header['alg'] !== 'RS256' ) {
                return new WP_Error( 'jwt_invalid_alg', 'Unsupported JWT algorithm; RS256 is required.' );
            }

            if ( empty( $header['kid'] ) || ! is_string( $header['kid'] ) ) {
                return new WP_Error( 'jwt_missing_kid', 'JWT header is missing required kid claim.' );
            }

            $jwks_data = $this->fetch_jwks( $jwks_url, false );
            if ( is_wp_error( $jwks_data ) ) {
                return $jwks_data;
            }

            $public_key_pem = $this->find_rsa_jwk_pem( $jwks_data, $header['kid'] );

            // Retry once bypassing cache on kid miss to handle key rotation
            if ( null === $public_key_pem ) {
                $jwks_data = $this->fetch_jwks( $jwks_url, true );
                if ( is_wp_error( $jwks_data ) ) {
                    return $jwks_data;
                }
                $public_key_pem = $this->find_rsa_jwk_pem( $jwks_data, $header['kid'] );
            }

            if ( null === $public_key_pem ) {
                return new WP_Error( 'jwt_unknown_kid', 'Unable to find matching signing key in JWKS.' );
            }

            $data_to_verify = $header_b64 . '.' . $payload_b64;
            $verified       = openssl_verify( $data_to_verify, $sig, $public_key_pem, OPENSSL_ALGO_SHA256 );

            if ( $verified !== 1 ) {
                return new WP_Error( 'jwt_invalid_signature', 'Invalid JWT signature.' );
            }
        }

        return $payload;
    }

    /* ==========================================================================
       3. AJAX HANDLERS
       ========================================================================== */

    public function ajax_discover_endpoints() {
        check_ajax_referer( 'aim_oauth_sso_discovery_nonce', 'security' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( 'Unauthorized user.' );
        }

        $discovery_url = esc_url_raw( $_POST['discovery_url'] ?? '' );

        if ( empty( $discovery_url ) ) {
            wp_send_json_error( 'Please enter a valid Discovery URL or Base Issuer URI.' );
        }

        if ( strpos( $discovery_url, '.well-known/openid-configuration' ) === false ) {
            $discovery_url = rtrim( $discovery_url, '/' ) . '/.well-known/openid-configuration';
        }

        $response = wp_remote_get( $discovery_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            wp_send_json_error( 'Failed to fetch OIDC configuration: ' . $response->get_error_message() );
        }

        $data = json_decode( wp_remote_retrieve_body( $response ), true );

        if ( empty( $data ) || ! is_array( $data ) ) {
            wp_send_json_error( 'Invalid JSON response received from Discovery endpoint.' );
        }

        $endpoints = array(
            'authorize_url' => $data['authorization_endpoint'] ?? '',
            'token_url'     => $data['token_endpoint'] ?? '',
            'userinfo_url'  => $data['userinfo_endpoint'] ?? '',
            'jwks_url'      => $data['jwks_uri'] ?? '',
        );

        if ( empty( $endpoints['authorize_url'] ) || empty( $endpoints['token_url'] ) ) {
            wp_send_json_error( 'Endpoints missing in Discovery document.' );
        }

        update_option( 'aim_oauth_authorize_url', sanitize_text_field( $endpoints['authorize_url'] ) );
        update_option( 'aim_oauth_token_url', sanitize_text_field( $endpoints['token_url'] ) );
        if ( ! empty( $endpoints['userinfo_url'] ) ) {
            update_option( 'aim_oauth_userinfo_url', sanitize_text_field( $endpoints['userinfo_url'] ) );
        }
        if ( ! empty( $endpoints['jwks_url'] ) ) {
            update_option( 'aim_oauth_jwks_url', sanitize_text_field( $endpoints['jwks_url'] ) );
        }

        wp_send_json_success( array(
            'message'   => 'Successfully fetched and auto-configured endpoints & JWKS URI!',
            'endpoints' => $endpoints,
        ));
    }

    public function ajax_regenerate_backdoor() {
        check_ajax_referer( 'aim_oauth_backdoor_nonce', 'security' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( 'Unauthorized.' );
        }

        $new_key = self::generate_6char_random_key();
        update_option( 'aim_oauth_backdoor_key', $new_key );

        wp_send_json_success( array(
            'new_key' => $new_key,
            'url'     => site_url( '/wp-login.php?bypass_oauth=' . $new_key ),
        ));
    }

    /* ==========================================================================
       4. TABBED ADMIN SETTINGS PAGE
       ========================================================================== */

    public function add_admin_menu() {
        add_options_page(
            'AIM OAuth & OIDC SSO',
            'AIM OAuth SSO',
            'manage_options',
            'aim-oauth-oidc-sso',
            array( $this, 'render_settings_page' )
        );
    }

    public function register_settings() {
        // Tab 1: General
        register_setting( $this->group_general, 'aim_oauth_auth_method', array( 'default' => 'client_secret_pkce' ) );
        register_setting( $this->group_general, 'aim_oauth_enable_redirect' );
        register_setting( $this->group_general, 'aim_oauth_client_id' );
        register_setting( $this->group_general, 'aim_oauth_client_secret' );
        register_setting( $this->group_general, 'aim_oauth_scopes' );
        register_setting( $this->group_general, 'aim_oauth_backdoor_key' );

        if ( ! get_option( 'aim_oauth_backdoor_key' ) ) {
            add_option( 'aim_oauth_backdoor_key', self::generate_6char_random_key() );
        }

        // Tab 2: Endpoints
        register_setting( $this->group_endpoints, 'aim_oauth_discovery_url' );
        register_setting( $this->group_endpoints, 'aim_oauth_authorize_url' );
        register_setting( $this->group_endpoints, 'aim_oauth_token_url' );
        register_setting( $this->group_endpoints, 'aim_oauth_userinfo_url' );
        register_setting( $this->group_endpoints, 'aim_oauth_jwks_url' );

        // Tab 3: Attributes
        register_setting( $this->group_attributes, 'aim_oauth_attr_email', array( 'default' => 'email' ) );
        register_setting( $this->group_attributes, 'aim_oauth_attr_username', array( 'default' => 'preferred_username' ) );
        register_setting( $this->group_attributes, 'aim_oauth_attr_first_name', array( 'default' => 'given_name' ) );
        register_setting( $this->group_attributes, 'aim_oauth_attr_last_name', array( 'default' => 'family_name' ) );
        register_setting( $this->group_attributes, 'aim_oauth_attr_display_name', array( 'default' => 'name' ) );
        register_setting( $this->group_attributes, 'aim_oauth_attr_avatar', array( 'default' => 'picture' ) );
        register_setting( $this->group_attributes, 'aim_oauth_default_role', array( 'default' => 'subscriber' ) );

        // Tab 4: WooCommerce
        register_setting( $this->group_woo, 'aim_oauth_woo_redirect_account' );

        // Tab 5: REST API Protection
        register_setting( $this->group_rest, 'aim_oauth_rest_protection_mode', array( 'default' => 'open' ) );

        // Tab 6: Profile Context
        register_setting(
            $this->group_profile,
            'aim_profile_mode',
            array(
                'default'           => 'auto',
                'sanitize_callback' => array( $this, 'sanitize_profile_mode' ),
            )
        );
        register_setting(
            $this->group_profile,
            'aim_profile_api_url',
            array(
                'default'           => '',
                'sanitize_callback' => array( $this, 'sanitize_base_url' ),
            )
        );
        register_setting(
            $this->group_profile,
            'aim_profile_hub_url',
            array(
                'default'           => '',
                'sanitize_callback' => array( $this, 'sanitize_base_url' ),
            )
        );
    }

    public function render_settings_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $active_tab           = isset( $_GET['tab'] ) ? sanitize_text_field( wp_unslash( $_GET['tab'] ) ) : 'general';
        $callback_url         = site_url( '/?oauth_callback=1' );
        $profile_callback_url = site_url( '/?aim_profile_callback=1' );
        $backdoor_key         = get_option( 'aim_oauth_backdoor_key', self::generate_6char_random_key() );
        $backdoor_url         = site_url( '/wp-login.php?bypass_oauth=' . esc_attr( $backdoor_key ) );
        $auth_method          = get_option( 'aim_oauth_auth_method', 'client_secret_pkce' );
        $rest_mode            = get_option( 'aim_oauth_rest_protection_mode', 'open' );
        $profile_mode         = get_option( 'aim_profile_mode', 'auto' );
        $woo_status           = $this->is_woocommerce_active() ? '<span style="color:green; font-weight:bold;">Detected & Active</span>' : '<span style="color:#666;">Not Active</span>';

        $current_option_group = $this->group_general;
        if ( $active_tab === 'endpoints' ) {
            $current_option_group = $this->group_endpoints;
        } elseif ( $active_tab === 'attributes' ) {
            $current_option_group = $this->group_attributes;
        } elseif ( $active_tab === 'woocommerce' ) {
            $current_option_group = $this->group_woo;
        } elseif ( $active_tab === 'rest_api' ) {
            $current_option_group = $this->group_rest;
        } elseif ( $active_tab === 'profile' ) {
            $current_option_group = $this->group_profile;
        }

        $get_tab_url = function( $tab_name ) {
            return admin_url( 'options-general.php?page=aim-oauth-oidc-sso&tab=' . $tab_name );
        };
        ?>
        <div class="wrap">
            <h1>AIM OAuth 2.0 PKCE & OIDC Single Sign-On</h1>
            <p>Manage authentication workflows, identity provider endpoints, attribute claims, WooCommerce, and REST API Protection.</p>

            <h2 class="nav-tab-wrapper">
                <a href="<?php echo esc_url( $get_tab_url( 'general' ) ); ?>" class="nav-tab <?php echo $active_tab == 'general' ? 'nav-tab-active' : ''; ?>">General Settings</a>
                <a href="<?php echo esc_url( $get_tab_url( 'endpoints' ) ); ?>" class="nav-tab <?php echo $active_tab == 'endpoints' ? 'nav-tab-active' : ''; ?>">Endpoints & Auto-Discovery</a>
                <a href="<?php echo esc_url( $get_tab_url( 'attributes' ) ); ?>" class="nav-tab <?php echo $active_tab == 'attributes' ? 'nav-tab-active' : ''; ?>">Attribute & Role Mapping</a>
                <a href="<?php echo esc_url( $get_tab_url( 'woocommerce' ) ); ?>" class="nav-tab <?php echo $active_tab == 'woocommerce' ? 'nav-tab-active' : ''; ?>">WooCommerce</a>
                <a href="<?php echo esc_url( $get_tab_url( 'rest_api' ) ); ?>" class="nav-tab <?php echo $active_tab == 'rest_api' ? 'nav-tab-active' : ''; ?>">REST API Protection</a>
                <a href="<?php echo esc_url( $get_tab_url( 'profile' ) ); ?>" class="nav-tab <?php echo $active_tab == 'profile' ? 'nav-tab-active' : ''; ?>">Profile Context</a>
            </h2>

            <form method="post" action="options.php" style="margin-top: 20px;">
                <?php settings_fields( $current_option_group ); ?>

                <?php if ( $active_tab == 'general' ) : ?>
                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">Authentication Method</th>
                            <td>
                                <fieldset>
                                    <label><input type="radio" name="aim_oauth_auth_method" value="client_secret" <?php checked( 'client_secret', $auth_method ); ?> /> <strong>Client ID & Client Secret Only</strong> (Standard Confidential Client)</label><br />
                                    <label><input type="radio" name="aim_oauth_auth_method" value="pkce_only" <?php checked( 'pkce_only', $auth_method ); ?> /> <strong>Client ID & Code PKCE Only</strong> (Public Client / No Client Secret)</label><br />
                                    <label><input type="radio" name="aim_oauth_auth_method" value="client_secret_pkce" <?php checked( 'client_secret_pkce', $auth_method ); ?> /> <strong>Client ID + Client Secret + Code PKCE</strong> (Maximum Security / Recommended)</label>
                                </fieldset>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Override WordPress Login Page</th>
                            <td>
                                <label>
                                    <input type="checkbox" name="aim_oauth_enable_redirect" value="1" <?php checked( 1, get_option( 'aim_oauth_enable_redirect' ), true ); ?> />
                                    <strong>Enable Forced OAuth Redirect</strong>
                                </label>
                                <p class="description">When unchecked, an <strong>"SSO Sign In"</strong> link/button will be displayed on standard <code>wp-login.php</code> instead.</p>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Client ID</th>
                            <td><input type="text" name="aim_oauth_client_id" value="<?php echo esc_attr( get_option( 'aim_oauth_client_id' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Client Secret</th>
                            <td>
                                <input type="password" name="aim_oauth_client_secret" value="<?php echo esc_attr( get_option( 'aim_oauth_client_secret' ) ); ?>" class="regular-text" />
                                <p class="description">Required for Client Secret auth methods. Leave blank if using Code PKCE Only.</p>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">OAuth / OIDC Scopes</th>
                            <td><input type="text" name="aim_oauth_scopes" value="<?php echo esc_attr( get_option( 'aim_oauth_scopes', 'openid profile email' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Emergency Backdoor Key</th>
                            <td>
                                <div style="display: flex; gap: 10px; align-items: center;">
                                    <input type="text" id="aim_oauth_backdoor_key" name="aim_oauth_backdoor_key" value="<?php echo esc_attr( $backdoor_key ); ?>" class="regular-text" maxlength="6" style="width: 120px; font-weight: bold; letter-spacing: 2px;" />
                                    <button type="button" id="btn_regen_backdoor" class="button button-secondary">Generate New 6-Char Key</button>
                                </div>
                                <p class="description">6-character random alphanumeric key used to bypass OAuth redirect.</p>
                            </td>
                        </tr>
                    </table>

                <?php elseif ( $active_tab == 'endpoints' ) : ?>
                    <div class="card" style="max-width: 800px; padding: 15px; margin-bottom: 20px; background: #fff; border: 1px solid #ccc;">
                        <h2>Auto-Discover Endpoints & JWKS</h2>
                        <p>Enter your OpenID Provider's Discovery URL or Base Issuer URI:</p>
                        <div style="display: flex; gap: 10px; align-items: center;">
                            <input type="url" id="aim_oauth_discovery_input" value="<?php echo esc_attr( get_option( 'aim_oauth_discovery_url', '' ) ); ?>" class="regular-text" placeholder="https://your-idp.com/.well-known/openid-configuration" />
                            <button type="button" id="btn_discover_oidc" class="button button-secondary">Fetch & Auto-Configure</button>
                        </div>
                        <p id="discovery_status" style="margin-top: 10px; font-weight: bold;"></p>
                    </div>

                    <input type="hidden" name="aim_oauth_discovery_url" id="aim_oauth_discovery_url_hidden" value="<?php echo esc_attr( get_option( 'aim_oauth_discovery_url', '' ) ); ?>" />

                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">Authorization Endpoint URL</th>
                            <td><input type="url" id="aim_oauth_authorize_url" name="aim_oauth_authorize_url" value="<?php echo esc_attr( get_option( 'aim_oauth_authorize_url' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Token Endpoint URL</th>
                            <td><input type="url" id="aim_oauth_token_url" name="aim_oauth_token_url" value="<?php echo esc_attr( get_option( 'aim_oauth_token_url' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">UserInfo Endpoint URL</th>
                            <td><input type="url" id="aim_oauth_userinfo_url" name="aim_oauth_userinfo_url" value="<?php echo esc_attr( get_option( 'aim_oauth_userinfo_url' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">JWKS URI (JSON Web Key Set)</th>
                            <td><input type="url" id="aim_oauth_jwks_url" name="aim_oauth_jwks_url" value="<?php echo esc_attr( get_option( 'aim_oauth_jwks_url' ) ); ?>" class="regular-text" /></td>
                        </tr>
                    </table>

                <?php elseif ( $active_tab == 'attributes' ) : ?>
                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">Email Attribute Claim</th>
                            <td><input type="text" name="aim_oauth_attr_email" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_email', 'email' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Username Attribute Claim</th>
                            <td><input type="text" name="aim_oauth_attr_username" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_username', 'preferred_username' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">First Name Attribute Claim</th>
                            <td><input type="text" name="aim_oauth_attr_first_name" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_first_name', 'given_name' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Last Name Attribute Claim</th>
                            <td><input type="text" name="aim_oauth_attr_last_name" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_last_name', 'family_name' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Display Name Attribute Claim</th>
                            <td><input type="text" name="aim_oauth_attr_display_name" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_display_name', 'name' ) ); ?>" class="regular-text" /></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Avatar / Picture Attribute Claim</th>
                            <td>
                                <input type="text" name="aim_oauth_attr_avatar" value="<?php echo esc_attr( get_option( 'aim_oauth_attr_avatar', 'picture' ) ); ?>" class="regular-text" />
                                <p class="description">OIDC <code>/userinfo</code> claim used to sync user avatars when no active external Profile avatar is set.</p>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Default Assigned Role</th>
                            <td>
                                <select name="aim_oauth_default_role">
                                    <?php wp_dropdown_roles( get_option( 'aim_oauth_default_role', 'subscriber' ) ); ?>
                                </select>
                            </td>
                        </tr>
                    </table>

                <?php elseif ( $active_tab == 'woocommerce' ) : ?>
                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">WooCommerce Integration Status</th>
                            <td><p><?php echo $woo_status; ?></p></td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Force Redirect WooCommerce /my-account/</th>
                            <td>
                                <label>
                                    <input type="checkbox" name="aim_oauth_woo_redirect_account" value="1" <?php checked( 1, get_option( 'aim_oauth_woo_redirect_account' ), true ); ?> />
                                    <strong>Auto-redirect unauthenticated users on WooCommerce Account page to Identity Provider</strong>
                                </label>
                                <p class="description">If left unchecked, an "SSO Sign In" button will be displayed on WooCommerce login forms instead.</p>
                            </td>
                        </tr>
                    </table>

                <?php elseif ( $active_tab == 'rest_api' ) : ?>
                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">REST API Access Mode</th>
                            <td>
                                <select name="aim_oauth_rest_protection_mode" style="min-width: 350px;">
                                    <option value="open" <?php selected( 'open', $rest_mode ); ?>>Open REST API (WordPress Default)</option>
                                    <option value="blocked" <?php selected( 'blocked', $rest_mode ); ?>>Completely Blocked to Unauthenticated Visitors</option>
                                    <option value="idp_bearer" <?php selected( 'idp_bearer', $rest_mode ); ?>>Require Valid Identity Provider Bearer Token</option>
                                </select>
                                <p class="description" style="margin-top: 10px;">
                                    <strong>Open:</strong> Public endpoints remain readable by anonymous requests.<br />
                                    <strong>Completely Blocked:</strong> All <code>/wp-json/</code> endpoints return HTTP 401 Unauthorized for visitors without an active logged-in browser session.<br />
                                    <strong>Bearer Token:</strong> Inspects incoming <code>Authorization: Bearer &lt;access_token&gt;</code> HTTP headers and authenticates requests dynamically against your Identity Provider.
                                </p>
                            </td>
                        </tr>
                    </table>

                <?php elseif ( $active_tab == 'profile' ) : ?>
                    <?php
                    $api_url_overridden = ( defined( 'AIM_PROFILE_API_URL' ) && ! empty( AIM_PROFILE_API_URL ) ) || ( is_string( getenv( 'AIM_PROFILE_API_URL' ) ) && '' !== trim( (string) getenv( 'AIM_PROFILE_API_URL' ) ) );
                    $hub_url_overridden = ( defined( 'AIM_PROFILE_HUB_URL' ) && ! empty( AIM_PROFILE_HUB_URL ) ) || ( is_string( getenv( 'AIM_PROFILE_HUB_URL' ) ) && '' !== trim( (string) getenv( 'AIM_PROFILE_HUB_URL' ) ) );
                    ?>
                    <table class="form-table">
                        <tr valign="top">
                            <th scope="row">Profile Resolution Mode</th>
                            <td>
                                <select name="aim_profile_mode" style="min-width: 350px;">
                                    <option value="auto" <?php selected( 'auto', $profile_mode ); ?>>Auto (Recommended)</option>
                                    <option value="userinfo_only" <?php selected( 'userinfo_only', $profile_mode ); ?>>UserInfo Only</option>
                                    <option value="profile_app" <?php selected( 'profile_app', $profile_mode ); ?>>Profile</option>
                                </select>
                                <p class="description" style="margin-top: 10px;">
                                    <strong>Auto:</strong> Uses OIDC <code>/userinfo</code> claims for standard Identity Providers, or resolves an external Profile when Profile API URL is configured and <code>/userinfo</code> omits persona claims.<br />
                                    <strong>UserInfo Only:</strong> Always completes login directly from OIDC <code>/userinfo</code> claims.<br />
                                    <strong>Profile:</strong> Always resolves the active Profile via the configured Profile API and Profile Hub.
                                </p>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Profile API URL</th>
                            <td>
                                <input type="url" name="aim_profile_api_url" value="<?php echo esc_attr( get_option( 'aim_profile_api_url', '' ) ); ?>" class="regular-text" placeholder="https://api.advanced.im" />
                                <p class="description">Base URL for the Profile API (can be overridden via <code>AIM_PROFILE_API_URL</code> constant or environment variable).</p>
                                <?php if ( $api_url_overridden ) : ?>
                                    <p class="description" style="color: #0073aa;"><strong>Active override:</strong> <code><?php echo esc_html( self::get_profile_api_url() ); ?></code></p>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr valign="top">
                            <th scope="row">Profile Hub URL</th>
                            <td>
                                <input type="url" name="aim_profile_hub_url" value="<?php echo esc_attr( get_option( 'aim_profile_hub_url', '' ) ); ?>" class="regular-text" placeholder="https://advanced.im" />
                                <p class="description">Base URL for the Profile Hub selection UI (can be overridden via <code>AIM_PROFILE_HUB_URL</code> constant or environment variable).</p>
                                <?php if ( $hub_url_overridden ) : ?>
                                    <p class="description" style="color: #0073aa;"><strong>Active override:</strong> <code><?php echo esc_html( self::get_profile_hub_url() ); ?></code></p>
                                <?php endif; ?>
                            </td>
                        </tr>
                    </table>
                <?php endif; ?>

                <?php submit_button(); ?>
            </form>

            <hr />
            <h2>System Summary</h2>
            <table class="widefat fixed" style="max-width: 800px;">
                <tr>
                    <td><strong>Redirect / Callback URL:</strong></td>
                    <td><code><?php echo esc_url( $callback_url ); ?></code></td>
                </tr>
                <tr>
                    <td><strong>Profile Callback URL:</strong></td>
                    <td><code><?php echo esc_url( $profile_callback_url ); ?></code></td>
                </tr>
                <tr>
                    <td><strong>Emergency Admin Bypass URL:</strong></td>
                    <td><code id="display_backdoor_url"><a href="<?php echo esc_url( $backdoor_url ); ?>" target="_blank"><?php echo esc_url( $backdoor_url ); ?></a></code></td>
                </tr>
            </table>
        </div>

        <script type="text/javascript">
            jQuery(document).ready(function($) {
                $('#btn_discover_oidc').on('click', function(e) {
                    e.preventDefault();
                    var discoveryUrl = $('#aim_oauth_discovery_input').val();
                    var $status = $('#discovery_status');

                    if (!discoveryUrl) {
                        $status.css('color', 'red').text('Please enter a Discovery URL.');
                        return;
                    }

                    $status.css('color', '#666').text('Fetching OIDC configuration & JWKS URI...');

                    $.post(ajaxurl, {
                        action: 'aim_oauth_sso_discover_endpoints',
                        discovery_url: discoveryUrl,
                        security: '<?php echo wp_create_nonce( "aim_oauth_sso_discovery_nonce" ); ?>'
                    }, function(response) {
                        if (response.success) {
                            $status.css('color', 'green').text(response.data.message);
                            $('#aim_oauth_authorize_url').val(response.data.endpoints.authorize_url);
                            $('#aim_oauth_token_url').val(response.data.endpoints.token_url);
                            if (response.data.endpoints.userinfo_url) {
                                $('#aim_oauth_userinfo_url').val(response.data.endpoints.userinfo_url);
                            }
                            if (response.data.endpoints.jwks_url) {
                                $('#aim_oauth_jwks_url').val(response.data.endpoints.jwks_url);
                            }
                            $('#aim_oauth_discovery_url_hidden').val(discoveryUrl);
                        } else {
                            $status.css('color', 'red').text('Error: ' + response.data);
                        }
                    });
                });

                $('#btn_regen_backdoor').on('click', function(e) {
                    e.preventDefault();
                    $.post(ajaxurl, {
                        action: 'aim_oauth_regenerate_backdoor',
                        security: '<?php echo wp_create_nonce( "aim_oauth_backdoor_nonce" ); ?>'
                    }, function(response) {
                        if (response.success) {
                            $('#aim_oauth_backdoor_key').val(response.data.new_key);
                            $('#display_backdoor_url').html('<a href="' + response.data.url + '" target="_blank">' + response.data.url + '</a>');
                            alert('New 6-character emergency backdoor key generated!');
                        }
                    });
                });
            });
        </script>
        <?php
    }

    /* ==========================================================================
       5. INTERCEPT LOGIN & WOOCOMMERCE ACCOUNT PAGES
       ========================================================================== */

    public function intercept_login_page() {
        if ( defined( 'DOING_CRON' ) && DOING_CRON) {
            return;
        }

        if ( isset( $_GET['action'] ) && $_GET['action'] === 'aim_sso_login' ) {
            $this->start_oauth_redirect();
        }

        if ( ! get_option( 'aim_oauth_enable_redirect' ) ) {
            return;
        }

        if ( isset( $_GET['action'] ) && $_GET['action'] === 'logout' ) {
            return;
        }

        $configured_backdoor = get_option( 'aim_oauth_backdoor_key' );
        if ( ! empty( $configured_backdoor ) && isset( $_GET['bypass_oauth'] ) && $_GET['bypass_oauth'] === $configured_backdoor ) {
            return;
        }

        $this->start_oauth_redirect();
    }

    public function intercept_woocommerce_account_page() {
        if ( ! $this->is_woocommerce_active() ) {
            return;
        }

        if ( is_account_page() && ! is_user_logged_in() && get_option( 'aim_oauth_woo_redirect_account' ) ) {
            $this->start_oauth_redirect( wc_get_page_permalink( 'myaccount' ) );
        }
    }

    private function start_oauth_redirect( $return_to = '' ) {
        $client_id     = get_option( 'aim_oauth_client_id' );
        $authorize_url = get_option( 'aim_oauth_authorize_url' );
        $auth_method   = get_option( 'aim_oauth_auth_method', 'client_secret_pkce' );

        if ( empty( $client_id ) || empty( $authorize_url ) ) {
            wp_die( 'OAuth SSO configuration is incomplete.' );
        }

        $redirect_uri = site_url( '/?oauth_callback=1' );
        $state        = wp_create_nonce( 'aim_oauth_oidc_state_nonce' );

        $_SESSION['aim_oauth_state']     = $state;
        $_SESSION['aim_oauth_return_to'] = ! empty( $return_to ) ? $return_to : ( $_GET['redirect_to'] ?? '' );

        $query_args = array(
            'response_type' => 'code',
            'client_id'     => $client_id,
            'redirect_uri'  => $redirect_uri,
            'scope'         => get_option( 'aim_oauth_scopes', 'openid profile email' ),
            'state'         => $state,
        );

        if ( in_array( $auth_method, array( 'pkce_only', 'client_secret_pkce' ), true ) ) {
            $verifier  = $this->generate_code_verifier();
            $challenge = $this->generate_code_challenge( $verifier );

            $_SESSION['aim_oauth_pkce_verifier'] = $verifier;

            $query_args['code_challenge']        = $challenge;
            $query_args['code_challenge_method'] = 'S256';
        }

        $auth_redirect = add_query_arg( $query_args, $authorize_url );
        wp_redirect( $auth_redirect );
        exit;
    }

    public function render_wplogin_sso_button() {
        if ( get_option( 'aim_oauth_enable_redirect' ) ) {
            return;
        }

        $sso_login_url = wp_login_url() . '?action=aim_sso_login';
        echo '<p style="margin-top: 15px; margin-bottom: 15px; text-align: center;">';
        echo '<a href="' . esc_url( $sso_login_url ) . '" class="button button-primary button-large" style="width: 100%; text-align: center; box-sizing: border-box; display: block; background: #007cba; border-color: #007cba; color: #fff; padding: 6px 12px; height: auto; font-size: 14px;">' . __( 'Sign in with Single Sign-On (SSO)', 'aim-oauth-oidc-sso' ) . '</a>';
        echo '</p>';
    }

    public function render_woocommerce_sso_button() {
        if ( is_user_logged_in() ) {
            return;
        }

        $sso_start_url = add_query_arg( array( 'start_sso' => '1' ), wc_get_page_permalink( 'myaccount' ) );
        if ( isset( $_GET['start_sso'] ) ) {
            $this->start_oauth_redirect( wc_get_page_permalink( 'myaccount' ) );
        }

        echo '<p class="form-row" style="margin-top: 15px; margin-bottom: 15px;">';
        echo '<a href="' . esc_url( $sso_start_url ) . '" class="buttonAlt button" style="width: 100%; text-align: center; display: block; background: #007cba; color: #fff; padding: 10px;">Sign in with SSO</a>';
        echo '</p>';
    }

    /* ==========================================================================
       6. HANDLE OAUTH CALLBACK & REDIRECT
       ========================================================================== */

    public function handle_oauth_callback() {
        if ( ! isset( $_GET['oauth_callback'] ) || ! isset( $_GET['code'] ) ) {
            return;
        }

        $state       = isset( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
        $saved_state = isset( $_SESSION['aim_oauth_state'] ) ? (string) $_SESSION['aim_oauth_state'] : '';
        if ( empty( $state ) || empty( $saved_state ) || ! hash_equals( $saved_state, $state ) || ! wp_verify_nonce( $state, 'aim_oauth_oidc_state_nonce' ) ) {
            wp_die( 'Security check failed: State parameter mismatch or expired session.' );
        }

        unset( $_SESSION['aim_oauth_state'] );

        $code          = sanitize_text_field( wp_unslash( $_GET['code'] ) );
        $client_id     = get_option( 'aim_oauth_client_id' );
        $client_secret = get_option( 'aim_oauth_client_secret' );
        $auth_method   = get_option( 'aim_oauth_auth_method', 'client_secret_pkce' );
        $token_url     = get_option( 'aim_oauth_token_url' );
        $userinfo_url  = get_option( 'aim_oauth_userinfo_url' );
        $jwks_url      = get_option( 'aim_oauth_jwks_url' );
        $redirect_uri  = site_url( '/?oauth_callback=1' );

        $body = array(
            'grant_type'   => 'authorization_code',
            'code'         => $code,
            'client_id'    => $client_id,
            'redirect_uri' => $redirect_uri,
        );

        if ( in_array( $auth_method, array( 'client_secret', 'client_secret_pkce' ), true ) && ! empty( $client_secret ) ) {
            $body['client_secret'] = $client_secret;
        }

        if ( in_array( $auth_method, array( 'pkce_only', 'client_secret_pkce' ), true ) && ! empty( $_SESSION['aim_oauth_pkce_verifier'] ) ) {
            $body['code_verifier'] = $_SESSION['aim_oauth_pkce_verifier'];
            unset( $_SESSION['aim_oauth_pkce_verifier'] );
        }

        $response = wp_remote_post( $token_url, array(
            'headers' => array( 'Accept' => 'application/json' ),
            'body'    => $body,
        ));

        if ( is_wp_error( $response ) ) {
            wp_die( 'OAuth Token Endpoint request error: ' . $response->get_error_message() );
        }

        $token_data   = json_decode( wp_remote_retrieve_body( $response ), true );
        $access_token = $token_data['access_token'] ?? null;
        $id_token     = $token_data['id_token'] ?? null;

        if ( ! $access_token && ! $id_token ) {
            wp_die( 'Authentication failed: No Access Token or ID Token returned from server.' );
        }

        $user_claims = array();

        if ( $id_token ) {
            $id_token_claims = $this->verify_rs256_jwt( (string) $id_token, (string) $jwks_url, null, (string) $client_id );
            if ( is_wp_error( $id_token_claims ) ) {
                wp_die( esc_html( 'Security check failed: ' . $id_token_claims->get_error_message() ) );
            }
            if ( is_array( $id_token_claims ) ) {
                $user_claims = array_merge( $user_claims, $id_token_claims );
            }
        }

        if ( ! empty( $userinfo_url ) && $access_token ) {
            $userinfo_response = wp_remote_get( $userinfo_url, array(
                'headers' => array(
                    'Authorization' => 'Bearer ' . $access_token,
                    'Accept'        => 'application/json',
                ),
            ));

            if ( ! is_wp_error( $userinfo_response ) ) {
                $userinfo_claims = json_decode( wp_remote_retrieve_body( $userinfo_response ), true );
                if ( is_array( $userinfo_claims ) ) {
                    $user_claims = array_merge( $user_claims, $userinfo_claims );
                }
            }
        }

        $this->authenticate_user( $user_claims, is_string( $access_token ) ? $access_token : null );
    }

    /* ==========================================================================
       7. PROVISION, AUTHENTICATE USER & DUAL-MODE PROFILE RESOLUTION
       ========================================================================== */

    private function find_user_by_oidc_claims( array $claims ): ?WP_User {
        $email_key = get_option( 'aim_oauth_attr_email', 'email' );
        $sub       = isset( $claims['sub'] ) ? sanitize_text_field( (string) $claims['sub'] ) : '';
        $iss       = isset( $claims['iss'] ) ? esc_url_raw( (string) $claims['iss'] ) : '';
        $email     = isset( $claims[ $email_key ] ) ? sanitize_email( (string) $claims[ $email_key ] ) : '';

        if ( '' !== $sub ) {
            $meta_query = array(
                'relation' => 'AND',
                array(
                    'key'     => 'aim_oidc_sub',
                    'value'   => $sub,
                    'compare' => '=',
                ),
            );

            if ( '' !== $iss ) {
                $meta_query[] = array(
                    'key'     => 'aim_oidc_iss',
                    'value'   => $iss,
                    'compare' => '=',
                );
            }

            $matched = get_users( array(
                'meta_query' => $meta_query,
                'number'     => 1,
            ) );

            if ( ! empty( $matched ) && $matched[0] instanceof WP_User ) {
                return $matched[0];
            }
        }

        if ( '' !== $email ) {
            $user = get_user_by( 'email', $email );
            if ( $user instanceof WP_User ) {
                if ( '' !== $sub ) {
                    update_user_meta( $user->ID, 'aim_oidc_sub', $sub );
                }
                if ( '' !== $iss ) {
                    update_user_meta( $user->ID, 'aim_oidc_iss', $iss );
                }
                return $user;
            }
        }

        return null;
    }

    private function extract_base_domain( string $url ): string {
        $host = wp_parse_url( $url, PHP_URL_HOST );
        if ( ! is_string( $host ) || '' === $host ) {
            return '';
        }
        $host = strtolower( $host );
        if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
            return $host;
        }
        $parts = explode( '.', $host );
        if ( count( $parts ) >= 2 ) {
            return implode( '.', array_slice( $parts, -2 ) );
        }
        return $host;
    }

    private function is_decoupled_idp_issuer( string $iss ): bool {
        if ( '' === $iss ) {
            return false;
        }

        $iss_domain = $this->extract_base_domain( $iss );
        if ( '' === $iss_domain ) {
            return false;
        }

        $hub_url = self::get_profile_hub_url();
        $api_url = self::get_profile_api_url();

        $hub_domain = '' !== $hub_url ? $this->extract_base_domain( $hub_url ) : '';
        $api_domain = '' !== $api_url ? $this->extract_base_domain( $api_url ) : '';

        return ( '' !== $hub_domain && $iss_domain === $hub_domain )
            || ( '' !== $api_domain && $iss_domain === $api_domain );
    }

    private function should_use_profile_app( array $claims, ?string $access_token ): bool {
        $profile_mode    = get_option( 'aim_profile_mode', 'auto' );
        $profile_api_url = self::get_profile_api_url();

        if ( $profile_mode === 'userinfo_only' ) {
            return false;
        }

        if ( '' === $profile_api_url || empty( $access_token ) ) {
            return false;
        }

        if ( $profile_mode === 'profile_app' ) {
            return true;
        }

        // 'auto' mode: use /userinfo directly if username claim is present and issuer is not our decoupled IdP
        $username_key = get_option( 'aim_oauth_attr_username', 'preferred_username' );
        $has_username = ! empty( $claims[ $username_key ] );
        $iss          = isset( $claims['iss'] ) ? (string) $claims['iss'] : '';

        if ( $has_username && ! $this->is_decoupled_idp_issuer( $iss ) ) {
            return false;
        }

        return true;
    }

    private function authenticate_user( array $claims, ?string $access_token = null ) {
        $email_key        = get_option( 'aim_oauth_attr_email', 'email' );
        $username_key     = get_option( 'aim_oauth_attr_username', 'preferred_username' );
        $first_name_key   = get_option( 'aim_oauth_attr_first_name', 'given_name' );
        $last_name_key    = get_option( 'aim_oauth_attr_last_name', 'family_name' );
        $display_name_key = get_option( 'aim_oauth_attr_display_name', 'name' );
        $avatar_key       = get_option( 'aim_oauth_attr_avatar', 'picture' );
        $default_role     = get_option( 'aim_oauth_default_role', 'subscriber' );

        $email = isset( $claims[ $email_key ] ) ? sanitize_email( (string) $claims[ $email_key ] ) : '';
        $sub   = isset( $claims['sub'] ) ? sanitize_text_field( (string) $claims['sub'] ) : '';
        $iss   = isset( $claims['iss'] ) ? esc_url_raw( (string) $claims['iss'] ) : '';

        $user = $this->find_user_by_oidc_claims( $claims );

        if ( ! $user ) {
            if ( empty( $email ) ) {
                wp_die( 'Authentication failed: Could not extract email.' );
            }

            $raw_username = '';
            if ( ! empty( $claims[ $username_key ] ) ) {
                $raw_username = (string) $claims[ $username_key ];
            } else {
                $email_prefix = strstr( $email, '@', true );
                if ( is_string( $email_prefix ) && '' !== $email_prefix ) {
                    $raw_username = $email_prefix;
                }
            }

            $username = sanitize_user( $raw_username, true );
            if ( '' === $username ) {
                $sub_clean = preg_replace( '/[^a-zA-Z0-9]/', '', $sub );
                $username  = ! empty( $sub_clean )
                    ? 'user_' . substr( $sub_clean, 0, 8 )
                    : 'user_' . wp_generate_password( 8, false, false );
            }

            $base_username = $username;
            $counter       = 1;
            while ( username_exists( $username ) ) {
                $username = $base_username . $counter;
                $counter++;
            }

            $random_password = wp_generate_password( 32, true, true );
            $user_id         = wp_create_user( $username, $random_password, $email );

            if ( is_wp_error( $user_id ) ) {
                wp_die( esc_html( 'Failed to provision account: ' . $user_id->get_error_message() ) );
            }

            $user = get_user_by( 'id', $user_id );

            if ( $this->is_woocommerce_active() && $default_role === 'subscriber' ) {
                $user->set_role( 'customer' );
            } else {
                $user->set_role( $default_role );
            }

            if ( '' !== $sub ) {
                update_user_meta( $user->ID, 'aim_oidc_sub', $sub );
            }
            if ( '' !== $iss ) {
                update_user_meta( $user->ID, 'aim_oidc_iss', $iss );
            }
        }

        // Sync /userinfo profile attributes on every login whenever present in claims
        $update_data = array( 'ID' => $user->ID );
        if ( ! empty( $claims[ $first_name_key ] ) ) {
            $update_data['first_name'] = sanitize_text_field( (string) $claims[ $first_name_key ] );
        }
        if ( ! empty( $claims[ $last_name_key ] ) ) {
            $update_data['last_name'] = sanitize_text_field( (string) $claims[ $last_name_key ] );
        }
        if ( ! empty( $claims[ $display_name_key ] ) ) {
            $update_data['display_name'] = sanitize_text_field( (string) $claims[ $display_name_key ] );
        }
        if ( count( $update_data ) > 1 ) {
            wp_update_user( $update_data );
        }

        if ( ! empty( $claims[ $avatar_key ] ) ) {
            $avatar_url = esc_url_raw( (string) $claims[ $avatar_key ] );
            if ( '' !== $avatar_url ) {
                update_user_meta( $user->ID, 'aim_idp_avatar_url', $avatar_url );
            }
        }

        $return_to = isset( $_SESSION['aim_oauth_return_to'] ) ? (string) $_SESSION['aim_oauth_return_to'] : '';
        unset( $_SESSION['aim_oauth_return_to'] );

        if ( $this->should_use_profile_app( $claims, $access_token ) ) {
            $this->resolve_active_profile( $user, (string) $access_token, $return_to );
            return;
        }

        $this->complete_login_redirect( $user, $return_to );
    }

    private function establish_wp_session( WP_User $user ): void {
        if ( ob_get_level() ) {
            ob_end_clean();
        }

        wp_clear_auth_cookie();
        wp_set_current_user( $user->ID );
        wp_set_auth_cookie( $user->ID, true );
        do_action( 'wp_login', $user->user_login, $user );
    }

    private function complete_login_redirect( WP_User $user, string $return_to = '', bool $session_established = false ): void {
        if ( ! $session_established ) {
            $this->establish_wp_session( $user );
        }

        if ( '' !== $return_to ) {
            wp_safe_redirect( esc_url_raw( $return_to ) );
        } elseif ( $this->is_woocommerce_active() && ! wp_is_maintenance_mode() ) {
            wp_safe_redirect( wc_get_page_permalink( 'myaccount' ) );
        } else {
            wp_safe_redirect( admin_url() );
        }
        exit;
    }

    private function apply_active_profile( WP_User $user, string $profile_token, array $profile_data ): void {
        $active_profile = array(
            'profile_id'   => sanitize_text_field( (string) ( $profile_data['profile_id'] ?? $profile_data['id'] ?? '' ) ),
            'handle'       => sanitize_text_field( (string) ( $profile_data['handle'] ?? '' ) ),
            'display_name' => sanitize_text_field( (string) ( $profile_data['display_name'] ?? '' ) ),
            'avatar_url'   => esc_url_raw( (string) ( $profile_data['avatar_url'] ?? '' ) ),
        );

        update_user_meta( $user->ID, 'aim_profile_token', $profile_token );
        update_user_meta( $user->ID, 'aim_active_profile', $active_profile );

        $display_name = '' !== $active_profile['display_name']
            ? $active_profile['display_name']
            : ( '' !== $active_profile['handle'] ? $active_profile['handle'] : $user->display_name );

        $nickname = '' !== $active_profile['handle'] ? $active_profile['handle'] : $display_name;

        wp_update_user( array(
            'ID'           => $user->ID,
            'display_name' => $display_name,
            'nickname'     => $nickname,
        ) );
    }

    private function redirect_to_profile_hub( WP_User $user, string $return_to, string $access_token = '', bool $is_switch = false ): void {
        $profile_hub_url = self::get_profile_hub_url();
        if ( '' === $profile_hub_url ) {
            wp_die( 'Profile Hub URL is not configured.' );
        }

        $client_id     = (string) get_option( 'aim_oauth_client_id', '' );
        $profile_state = bin2hex( random_bytes( 16 ) );

        set_transient(
            'aim_profile_handoff_' . $user->ID,
            array(
                'return_to'    => $return_to,
                'access_token' => $access_token,
                'state'        => $profile_state,
            ),
            10 * MINUTE_IN_SECONDS
        );

        $query_args = array(
            'client_id' => $client_id,
            'platform'  => 'wordpress',
            'return_to' => site_url( '/?aim_profile_callback=1' ),
            'state'     => $profile_state,
        );

        if ( $is_switch ) {
            $query_args['prompt'] = 'select_profile';
        }

        $hub_redirect_url = add_query_arg( $query_args, $profile_hub_url . '/profiles/select' );
        $hub_host         = wp_parse_url( $profile_hub_url, PHP_URL_HOST );

        if ( is_string( $hub_host ) && '' !== $hub_host ) {
            add_filter(
                'allowed_redirect_hosts',
                static function ( $hosts ) use ( $hub_host ) {
                    $hosts[] = $hub_host;
                    return array_unique( $hosts );
                }
            );
        }

        wp_safe_redirect( $hub_redirect_url );
        exit;
    }

    private function resolve_active_profile( WP_User $user, string $access_token, string $return_to ): void {
        $profile_api_url = self::get_profile_api_url();
        $profile_mode    = get_option( 'aim_profile_mode', 'auto' );
        $client_id       = (string) get_option( 'aim_oauth_client_id', '' );

        $response = wp_remote_post(
            $profile_api_url . '/me/profiles/resolve',
            array(
                'timeout' => 10,
                'headers' => array(
                    'Authorization' => 'Bearer ' . $access_token,
                    'Content-Type'  => 'application/json',
                    'Accept'        => 'application/json',
                ),
                'body'    => wp_json_encode( array(
                    'client_id' => $client_id,
                    'platform'  => 'wordpress',
                ) ),
            )
        );

        if ( is_wp_error( $response ) ) {
            error_log( 'AIM OAuth SSO Profile resolution error: ' . $response->get_error_message() );
            if ( $profile_mode === 'profile_app' ) {
                wp_die( esc_html( 'Profile resolution failed: ' . $response->get_error_message() ) );
            }
            $this->complete_login_redirect( $user, $return_to );
            return;
        }

        $status_code = (int) wp_remote_retrieve_response_code( $response );
        $body        = json_decode( wp_remote_retrieve_body( $response ), true );

        if ( $status_code === 200 && is_array( $body ) ) {
            $profile_token = (string) ( $body['profile_token'] ?? $body['token'] ?? '' );
            if ( '' === $profile_token ) {
                if ( $profile_mode === 'profile_app' ) {
                    wp_die( 'Profile resolution failed: Missing profile token in response.' );
                }
                $this->complete_login_redirect( $user, $return_to );
                return;
            }

            $jwks_url = $profile_api_url . '/.well-known/profile-jwks.json';
            $verified = $this->verify_rs256_jwt( $profile_token, $jwks_url );
            if ( is_wp_error( $verified ) ) {
                wp_die( esc_html( 'Profile token verification failed: ' . $verified->get_error_message() ) );
            }

            $expected_sub = (string) get_user_meta( $user->ID, 'aim_oidc_sub', true );
            if ( '' !== $expected_sub && ( empty( $verified['sub'] ) || ! hash_equals( $expected_sub, (string) $verified['sub'] ) ) ) {
                wp_die( 'Profile token verification failed: Subject mismatch.' );
            }

            $profile_data = isset( $body['profile'] ) && is_array( $body['profile'] ) ? $body['profile'] : $verified;
            $this->apply_active_profile( $user, $profile_token, $profile_data );
            $this->complete_login_redirect( $user, $return_to );
            return;
        }

        if ( $status_code === 428 || $status_code === 403 ) {
            $this->establish_wp_session( $user );
            $this->redirect_to_profile_hub( $user, $return_to, $access_token, false );
            return;
        }

        error_log( 'AIM OAuth SSO Profile resolution unexpected HTTP status: ' . $status_code );
        if ( $profile_mode === 'profile_app' ) {
            wp_die( esc_html( 'Profile resolution failed with HTTP ' . $status_code . '.' ) );
        }
        $this->complete_login_redirect( $user, $return_to );
    }

    /* ==========================================================================
       7B. PROFILE CALLBACK, SWITCHER UI, AVATARS, API HELPER & LOGOUT
       ========================================================================== */

    public function handle_profile_callback() {
        if ( ! isset( $_GET['aim_profile_callback'] ) ) {
            return;
        }

        if ( ! is_user_logged_in() ) {
            wp_die( 'Authentication required to complete profile selection.' );
        }

        $user          = wp_get_current_user();
        $transient_key = 'aim_profile_handoff_' . $user->ID;
        $handoff       = get_transient( $transient_key );
        delete_transient( $transient_key );

        $state = isset( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
        if ( ! is_array( $handoff ) || empty( $handoff['state'] ) || '' === $state || ! hash_equals( (string) $handoff['state'], $state ) ) {
            wp_die( 'Security check failed: Invalid or expired profile selection state.' );
        }

        $ticket = isset( $_GET['profile_ticket'] ) ? sanitize_text_field( wp_unslash( $_GET['profile_ticket'] ) ) : '';
        if ( '' === $ticket ) {
            wp_die( 'Profile selection failed: Missing profile ticket.' );
        }

        $profile_api_url = self::get_profile_api_url();
        if ( '' === $profile_api_url ) {
            wp_die( 'Profile API URL is not configured.' );
        }

        $client_id = (string) get_option( 'aim_oauth_client_id', '' );
        $headers   = array(
            'Content-Type' => 'application/json',
            'Accept'       => 'application/json',
        );

        if ( ! empty( $handoff['access_token'] ) ) {
            $headers['Authorization'] = 'Bearer ' . (string) $handoff['access_token'];
        }

        $response = wp_remote_post(
            $profile_api_url . '/profiles/exchange-ticket',
            array(
                'timeout' => 10,
                'headers' => $headers,
                'body'    => wp_json_encode( array(
                    'ticket'    => $ticket,
                    'client_id' => $client_id,
                ) ),
            )
        );

        if ( is_wp_error( $response ) ) {
            wp_die( esc_html( 'Profile ticket exchange error: ' . $response->get_error_message() ) );
        }

        $status_code = (int) wp_remote_retrieve_response_code( $response );
        $body        = json_decode( wp_remote_retrieve_body( $response ), true );

        if ( $status_code !== 200 || ! is_array( $body ) ) {
            wp_die( esc_html( 'Profile ticket exchange failed with HTTP ' . $status_code . '.' ) );
        }

        $profile_token = (string) ( $body['profile_token'] ?? $body['token'] ?? '' );
        if ( '' === $profile_token ) {
            wp_die( 'Profile ticket exchange failed: Missing profile token.' );
        }

        $jwks_url = $profile_api_url . '/.well-known/profile-jwks.json';
        $verified = $this->verify_rs256_jwt( $profile_token, $jwks_url );
        if ( is_wp_error( $verified ) ) {
            wp_die( esc_html( 'Profile token verification failed: ' . $verified->get_error_message() ) );
        }

        $expected_sub = (string) get_user_meta( $user->ID, 'aim_oidc_sub', true );
        if ( '' === $expected_sub || empty( $verified['sub'] ) || ! hash_equals( $expected_sub, (string) $verified['sub'] ) ) {
            wp_die( 'Profile token verification failed: Subject mismatch.' );
        }

        $profile_data = isset( $body['profile'] ) && is_array( $body['profile'] ) ? $body['profile'] : $verified;
        $this->apply_active_profile( $user, $profile_token, $profile_data );

        $return_to = isset( $handoff['return_to'] ) ? (string) $handoff['return_to'] : '';
        $this->complete_login_redirect( $user, $return_to, true );
    }

    public function handle_switch_profile() {
        if ( ! isset( $_GET['aim_switch_profile'] ) ) {
            return;
        }

        if ( ! is_user_logged_in() ) {
            wp_safe_redirect( wp_login_url() );
            exit;
        }

        $nonce = isset( $_GET['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ) : '';
        if ( '' === $nonce || ! wp_verify_nonce( $nonce, 'aim_switch_profile' ) ) {
            wp_die( 'Security check failed: Invalid profile switch request.' );
        }

        $user      = wp_get_current_user();
        $return_to = isset( $_GET['redirect_to'] ) ? esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ) : '';
        if ( '' === $return_to ) {
            $referer   = wp_get_referer();
            $return_to = is_string( $referer ) && '' !== $referer ? $referer : home_url();
        }

        $this->redirect_to_profile_hub( $user, $return_to, '', true );
    }

    public function filter_avatar_data( $args, $id_or_email ) {
        $user_id = 0;

        if ( is_numeric( $id_or_email ) ) {
            $user_id = (int) $id_or_email;
        } elseif ( $id_or_email instanceof WP_User ) {
            $user_id = (int) $id_or_email->ID;
        } elseif ( $id_or_email instanceof WP_Post ) {
            $user_id = (int) $id_or_email->post_author;
        } elseif ( $id_or_email instanceof WP_Comment ) {
            if ( ! empty( $id_or_email->user_id ) ) {
                $user_id = (int) $id_or_email->user_id;
            } elseif ( ! empty( $id_or_email->comment_author_email ) ) {
                $user = get_user_by( 'email', $id_or_email->comment_author_email );
                if ( $user instanceof WP_User ) {
                    $user_id = (int) $user->ID;
                }
            }
        } elseif ( is_string( $id_or_email ) && is_email( $id_or_email ) ) {
            $user = get_user_by( 'email', $id_or_email );
            if ( $user instanceof WP_User ) {
                $user_id = (int) $user->ID;
            }
        }

        if ( $user_id <= 0 ) {
            return $args;
        }

        $avatar_url     = '';
        $active_profile = get_user_meta( $user_id, 'aim_active_profile', true );
        if ( is_array( $active_profile ) && ! empty( $active_profile['avatar_url'] ) ) {
            $avatar_url = esc_url_raw( (string) $active_profile['avatar_url'] );
        }

        if ( '' === $avatar_url ) {
            $idp_avatar = get_user_meta( $user_id, 'aim_idp_avatar_url', true );
            if ( is_string( $idp_avatar ) && '' !== $idp_avatar ) {
                $avatar_url = esc_url_raw( $idp_avatar );
            }
        }

        if ( '' !== $avatar_url ) {
            $args['url']          = $avatar_url;
            $args['found_avatar'] = true;
        }

        return $args;
    }

    public function add_admin_bar_profile_switcher( $wp_admin_bar ) {
        if ( ! is_user_logged_in() || '' === self::get_profile_hub_url() ) {
            return;
        }

        $active_profile = get_user_meta( get_current_user_id(), 'aim_active_profile', true );
        if ( ! is_array( $active_profile ) || empty( $active_profile['handle'] ) ) {
            return;
        }

        $handle     = ltrim( (string) $active_profile['handle'], '@' );
        $switch_url = wp_nonce_url( site_url( '/?aim_switch_profile=1' ), 'aim_switch_profile' );

        $wp_admin_bar->add_node( array(
            'id'    => 'aim-switch-profile',
            'title' => sprintf( 'Switch Profile: @%s', esc_html( $handle ) ),
            'href'  => esc_url( $switch_url ),
            'meta'  => array(
                'title' => __( 'Switch Active Profile', 'aim-oauth-oidc-sso' ),
            ),
        ) );
    }

    public function render_switch_profile_shortcode( $atts = array() ): string {
        if ( ! is_user_logged_in() || '' === self::get_profile_hub_url() ) {
            return '';
        }

        $active_profile = get_user_meta( get_current_user_id(), 'aim_active_profile', true );
        if ( ! is_array( $active_profile ) || empty( $active_profile['handle'] ) ) {
            return '';
        }

        $atts = shortcode_atts(
            array(
                'class'       => 'aim-switch-profile-link',
                'redirect_to' => '',
            ),
            is_array( $atts ) ? $atts : array(),
            'aim_switch_profile'
        );

        $handle     = ltrim( (string) $active_profile['handle'], '@' );
        $switch_url = site_url( '/?aim_switch_profile=1' );
        if ( ! empty( $atts['redirect_to'] ) ) {
            $switch_url = add_query_arg( 'redirect_to', esc_url_raw( (string) $atts['redirect_to'] ), $switch_url );
        }
        $switch_url = wp_nonce_url( $switch_url, 'aim_switch_profile' );

        return sprintf(
            '<a href="%s" class="%s">%s</a>',
            esc_url( $switch_url ),
            esc_attr( (string) $atts['class'] ),
            esc_html( sprintf( 'Switch Profile: @%s', $handle ) )
        );
    }

    public static function api_request( string $path, array $args = array() ) {
        $base_url = self::get_profile_api_url();
        if ( '' === $base_url ) {
            return new WP_Error( 'aim_profile_api_unconfigured', 'Profile API URL is not configured.' );
        }

        $url     = $base_url . '/' . ltrim( $path, '/' );
        $headers = isset( $args['headers'] ) && is_array( $args['headers'] ) ? $args['headers'] : array();

        $has_accept        = false;
        $has_profile_token = false;
        foreach ( array_keys( $headers ) as $header_name ) {
            $lower = strtolower( (string) $header_name );
            if ( $lower === 'accept' ) {
                $has_accept = true;
            } elseif ( $lower === 'x-profile-token' ) {
                $has_profile_token = true;
            }
        }

        if ( ! $has_accept ) {
            $headers['Accept'] = 'application/json';
        }

        if ( ! $has_profile_token ) {
            $token = self::$rest_profile_token;
            if ( empty( $token ) && is_user_logged_in() ) {
                $token = (string) get_user_meta( get_current_user_id(), 'aim_profile_token', true );
            }
            if ( is_string( $token ) && '' !== $token ) {
                $headers['X-Profile-Token'] = $token;
            }
        }

        $args['headers'] = $headers;
        if ( ! isset( $args['timeout'] ) ) {
            $args['timeout'] = 10;
        }

        return wp_remote_request( $url, $args );
    }

    public function handle_logout( $user_id = 0 ) {
        $uid = (int) $user_id;
        if ( $uid > 0 ) {
            delete_user_meta( $uid, 'aim_profile_token' );
            delete_transient( 'aim_profile_handoff_' . $uid );
        }

        if ( wp_is_maintenance_mode() || ( $this->is_woocommerce_active() && ! is_account_page() ) ) {
            wp_redirect( wp_login_url() );
        } elseif ( $this->is_woocommerce_active() ) {
            wp_redirect( wc_get_page_permalink( 'myaccount' ) );
        } else {
            wp_redirect( home_url() );
        }
        exit;
    }

    /* ==========================================================================
       8. REST API PROTECTION ENGINE
       ========================================================================== */

    /**
     * Authenticates incoming REST requests via Identity Provider Bearer token
     */
    public function authenticate_rest_bearer_token( $user_id ) {
        self::$rest_profile_context = null;
        self::$rest_profile_token   = null;
        self::$rest_profile_error   = null;

        if ( ! empty( $user_id ) ) {
            return $user_id; // Already authenticated
        }

        $mode = get_option( 'aim_oauth_rest_protection_mode', 'open' );
        if ( $mode !== 'idp_bearer' ) {
            return $user_id;
        }

        // Check for Bearer token in Authorization HTTP header
        $auth_header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if ( empty( $auth_header ) || strpos( sanitize_text_field( $auth_header ), 'Bearer ' ) !== 0 ) {
            return $user_id;
        }

        $access_token = trim( substr( sanitize_text_field( $auth_header ), 7 ) );
        $userinfo_url = get_option( 'aim_oauth_userinfo_url' );

        if ( empty( $access_token ) || empty( $userinfo_url ) ) {
            return $user_id;
        }

        // Validate Bearer token with Identity Provider UserInfo Endpoint
        $response = wp_remote_get( $userinfo_url, array(
            'headers' => array(
                'Authorization' => 'Bearer ' . $access_token,
                'Accept'        => 'application/json',
            ),
        ));

        if ( ! is_wp_error( $response ) && (int) wp_remote_retrieve_response_code( $response ) === 200 ) {
            $claims = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( is_array( $claims ) ) {
                $user = $this->find_user_by_oidc_claims( $claims );
                if ( $user instanceof WP_User ) {
                    $raw_profile_token = isset( $_SERVER['HTTP_X_PROFILE_TOKEN'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_PROFILE_TOKEN'] ) ) ) : '';
                    $profile_api_url   = self::get_profile_api_url();

                    if ( '' !== $raw_profile_token && '' !== $profile_api_url ) {
                        $verified = $this->verify_rs256_jwt( $raw_profile_token, $profile_api_url . '/.well-known/profile-jwks.json' );
                        if ( is_wp_error( $verified ) ) {
                            self::$rest_profile_error = new WP_Error(
                                'rest_invalid_profile_token',
                                __( 'Invalid or expired X-Profile-Token.', 'aim-oauth-oidc-sso' ),
                                array( 'status' => 403 )
                            );
                        } else {
                            $expected_sub = (string) get_user_meta( $user->ID, 'aim_oidc_sub', true );
                            if ( '' !== $expected_sub && ( empty( $verified['sub'] ) || ! hash_equals( $expected_sub, (string) $verified['sub'] ) ) ) {
                                self::$rest_profile_error = new WP_Error(
                                    'rest_invalid_profile_token',
                                    __( 'X-Profile-Token subject does not match authenticated user.', 'aim-oauth-oidc-sso' ),
                                    array( 'status' => 403 )
                                );
                            } else {
                                self::$rest_profile_context = $verified;
                                self::$rest_profile_token   = $raw_profile_token;
                            }
                        }
                    }

                    return $user->ID; // Dynamically authenticates user for REST API scope
                }
            }
        }

        return $user_id;
    }

    /**
     * Enforces selected REST API protection mode
     */
    public function enforce_rest_api_protection( $result ) {
        if ( ! empty( $result ) ) {
            return $result;
        }

        if ( self::$rest_profile_error instanceof WP_Error ) {
            return self::$rest_profile_error;
        }

        $mode = get_option( 'aim_oauth_rest_protection_mode', 'open' );

        if ( $mode === 'open' ) {
            return $result;
        }

        // If user is authenticated via cookie, session, or Bearer token, allow request
        if ( is_user_logged_in() ) {
            return $result;
        }

        // Block unauthenticated REST API requests
        return new WP_Error(
            'rest_unauthorized',
            __( 'Access to WordPress REST API endpoints is restricted.', 'aim-oauth-oidc-sso' ),
            array( 'status' => 401 )
        );
    }
}

register_uninstall_hook( __FILE__, array( 'AIM_OAuth_OIDC_SSO', 'on_uninstall' ) );

new AIM_OAuth_OIDC_SSO();
