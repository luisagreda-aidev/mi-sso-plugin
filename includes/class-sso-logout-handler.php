<?php

class SSO_Logout_Handler {

    public function initiate_slo( $user_id ) {
        $settings = get_option('sso_plugin_settings');
        if ( empty($settings['sso_slo_enabled']) ) {
            return;
        }

        $user = get_user_by('id', $user_id);
        if (!$user) {
            return;
        }

        SSO_Logger::log("SLO iniciado por el usuario {$user->user_email} en " . home_url());

        $host_url = ('host' === $settings['sso_role']) ? home_url() : $settings['sso_host_url'];
        $api_url = trailingslashit($host_url) . 'wp-json/sso/v1/logout_propagate';

        $args = array(
            'method'    => 'POST',
            'timeout'   => 10, // Timeout consistente
            'sslverify' => true,
            'headers'   => array(
                'User-Agent' => 'WordPress-SSO-Plugin/' . MI_SSO_PLUGIN_VERSION,
                'Content-Type' => 'application/x-www-form-urlencoded',
            ),
            'body'      => array(
                'user_email'    => $user->user_email,
                'client_secret' => $settings['sso_secret_key'],
                'initiator_url' => home_url(),
            ),
        );

        // Intentar hasta 2 veces en caso de error de red
        $max_attempts = 2;
        $attempt = 1;
        $response = null;

        while ($attempt <= $max_attempts) {
            $response = wp_remote_post($api_url, $args);
            
            if (!is_wp_error($response)) {
                break; // Éxito, salir del bucle
            }
            
            if ($attempt < $max_attempts) {
                SSO_Logger::log("SLO Attempt {$attempt} failed for {$api_url}, retrying...");
                sleep(1); // Breve pausa antes del reintento
            }
            
            $attempt++;
        }

        if ( is_wp_error( $response ) ) {
            SSO_Logger::log( "SLO Initiate: Error al contactar al Host en {$api_url}. Error: " . $response->get_error_message() );
        } elseif ( wp_remote_retrieve_response_code( $response ) >= 400 ) {
            SSO_Logger::log( "SLO Initiate: El Host en {$api_url} devolvió un error. Código: " . wp_remote_retrieve_response_code( $response ) );
        }
    }

    public function propagate_slo( WP_REST_Request $request ) {

        $email = sanitize_email($request['user_email']);
        $initiator_url = esc_url_raw($request['initiator_url']);
        SSO_Logger::log("SLO Propagate: Recibida petición para cerrar sesión de {$email} desde {$initiator_url}.");

        $settings = get_option('sso_plugin_settings');
        $allowed_clients_raw = isset($settings['sso_allowed_clients']) ? $settings['sso_allowed_clients'] : '';
        $clients = array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));

        $normalized_initiator_url = SSO_Helper::normalize_url($initiator_url);

        foreach ($clients as $client_url) {
            if (SSO_Helper::normalize_url($client_url) === $normalized_initiator_url) {
                continue;
            }
            $this->send_logout_request($client_url, $email, $settings['sso_secret_key']);
        }

        // Ahora, el Host debe cerrar la sesión del usuario localmente.
        // No llamamos a execute_slo a través de una petición HTTP a sí mismo,
        // sino que ejecutamos la lógica directamente para mayor eficiencia y robustez.
        $user = get_user_by('email', $email);
        if ($user) {
            SSO_Logger::log("SLO Propagate: Cerrando sesiones locales en el Host para el usuario {$email}.");
            $sessions = WP_Session_Tokens::get_instance($user->ID);
            $sessions->destroy_all();
        }

        return new WP_REST_Response(array('status' => 'ok'), 200);
    }

    public function execute_slo( WP_REST_Request $request ) {

        $email = sanitize_email($request['user_email']);
        $user = get_user_by('email', $email);

        if ($user) {
            SSO_Logger::log("SLO Execute: Cerrando todas las sesiones para el usuario {$email}.");
            $sessions = WP_Session_Tokens::get_instance($user->ID);
            $sessions->destroy_all();
        } else {
            SSO_Logger::log("SLO Execute: Usuario {$email} no encontrado localmente, no se requiere acción.");
        }

        return new WP_REST_Response(array('status' => 'ok'), 200);
    }

    private function send_logout_request($url, $email, $secret) {
        $api_url = trailingslashit($url) . 'wp-json/sso/v1/logout_execute';
        SSO_Logger::log("SLO Propagate: Enviando orden de cierre de sesión a {$api_url} para el usuario {$email}.");
        $args = array(
            'method'    => 'POST',
            'timeout'   => 10, // Timeout consistente
            'sslverify' => true,
            'headers'   => array(
                'User-Agent' => 'WordPress-SSO-Plugin/' . MI_SSO_PLUGIN_VERSION,
                'Content-Type' => 'application/x-www-form-urlencoded',
            ),
            'body'      => array(
                'user_email'    => $email,
                'client_secret' => $secret,
            ),
        );

        // Intentar hasta 2 veces en caso de error de red
        $max_attempts = 2;
        $attempt = 1;
        $response = null;

        while ($attempt <= $max_attempts) {
            $response = wp_remote_post($api_url, $args);
            
            if (!is_wp_error($response)) {
                break; // Éxito, salir del bucle
            }
            
            if ($attempt < $max_attempts) {
                SSO_Logger::log("SLO Attempt {$attempt} failed for {$api_url}, retrying...");
                sleep(1); // Breve pausa antes del reintento
            }
            
            $attempt++;
        }

        if ( is_wp_error( $response ) ) {
            SSO_Logger::log( "SLO Propagate ERROR: Falló la conexión con {$api_url}. Error: " . $response->get_error_message() );
            return false;
        }
        
        $response_code = wp_remote_retrieve_response_code( $response );
        if ( $response_code >= 400 ) {
            SSO_Logger::log( "SLO Propagate ERROR: El cliente en {$api_url} devolvió un error. Código: " . $response_code );
            return false;
        }

        return true;
    }

}
