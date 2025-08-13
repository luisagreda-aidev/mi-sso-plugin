<?php

class SSO_Host {

    private $pms_integration;

    public function __construct() {
        // Inicializar la integración con PMS Pro
        $this->pms_integration = new SSO_PMS_Integration();
    }

    public function handle_authentication( WP_REST_Request $request ) {
        $settings = get_option('sso_plugin_settings');

        $params = $request->get_params();
        $client_secret = $params['client_secret'] ?? '';
        $client_url = trailingslashit($params['client_url'] ?? '');
        $username = $params['username'] ?? '';
        $password_hash = $params['password_hash'] ?? '';
        $salt = $params['salt'] ?? '';
        $timestamp = $params['timestamp'] ?? 0;
        $signature = $params['signature'] ?? '';

        SSO_Logger::log( "Recibida petición de autenticación desde {$client_url}" );

        // Verificar rate limiting por IP
        $client_ip = SSO_Helper::get_client_ip();
        if (!SSO_Rate_Limiter::check_rate_limit($client_ip, 'auth_attempts')) {
            SSO_Logger::log("Rate limit excedido para IP {$client_ip} en petición de autenticación");
            return new WP_Error('sso_rate_limited', 'Demasiados intentos de autenticación.', array('status' => 429));
        }

        // Verificar que este sitio está configurado como Host
        if ( !isset($settings['sso_role']) || 'host' !== $settings['sso_role'] ) {
            SSO_Logger::log( "Petición rechazada: El servicio SSO no está activo en este host." );
            return new WP_Error( 'sso_inactive', 'El servicio SSO no está activo en este host.', array( 'status' => 503 ) );
        }

        // Verificar clave secreta
        $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
        if (empty($client_secret) || $client_secret !== $stored_secret) {
            SSO_Logger::log("Petición rechazada: Clave secreta inválida desde {$client_url}");
            return new WP_Error('sso_invalid_secret', 'Clave secreta inválida.', array('status' => 401));
        }

        // Validar timestamp para prevenir replay attacks
        if (!SSO_Helper::validate_timestamp($timestamp)) {
            SSO_Logger::log("Petición rechazada: Timestamp inválido o expirado desde {$client_url}");
            return new WP_Error('sso_invalid_timestamp', 'Solicitud expirada o inválida.', array('status' => 401));
        }

        // Validar firma HMAC
        $data_to_verify = $params;
        unset($data_to_verify['signature']); // Remover firma para validación

        if (!SSO_Helper::validate_hmac_signature($data_to_verify, $signature, $stored_secret)) {
            SSO_Logger::log("Petición rechazada: Firma HMAC inválida desde {$client_url}");
            return new WP_Error('sso_invalid_signature', 'Firma de solicitud inválida.', array('status' => 401));
        }

        // Verificar que la URL del cliente está en la lista de autorizados
        $allowed_clients_raw = isset($settings['sso_allowed_clients']) ? $settings['sso_allowed_clients'] : '';
        $allowed_clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));

        if (empty($allowed_clients_list)) {
            SSO_Logger::log( "Petición rechazada: No hay clientes autorizados configurados." );
            return new WP_Error( 'sso_no_clients', 'No hay clientes autorizados configurados.', array( 'status' => 403 ) );
        }

        $normalized_allowed_clients = array_map(array('SSO_Helper', 'normalize_url'), $allowed_clients_list);
        $normalized_client_url = SSO_Helper::normalize_url($client_url);

        if ( ! in_array( $normalized_client_url, $normalized_allowed_clients, true ) ) {
            SSO_Logger::log( "Petición rechazada: URL de cliente no autorizada {$client_url} (normalizada a {$normalized_client_url})" );
            return new WP_Error( 'sso_unauthorized_client', 'El sitio cliente no está autorizado.', array( 'status' => 403 ) );
        }

        // Validación adicional de entrada
        if (strlen($username) > 60 || empty($password_hash) || empty($salt)) {
            SSO_Logger::log( "Petición rechazada: Credenciales con formato inválido desde {$client_url}" );
            return new WP_Error( 'sso_invalid_credentials', 'Formato de credenciales inválido.', array( 'status' => 400 ) );
        }

        // Obtener usuario por nombre de usuario
        $user = get_user_by('login', $username);
        if (!$user) {
            // También intentar por email
            $user = get_user_by('email', $username);
        }

        if (!$user) {
            SSO_Logger::log( "Usuario '{$username}' no encontrado desde {$client_url}" );
            return new WP_Error( 'sso_authentication_failed', 'Nombre de usuario o contraseña incorrectos.', array( 'status' => 401 ) );
        }

        // NOTA: Para verificar la contraseña correctamente, necesitamos que el cliente
        // envíe un hash que podamos verificar contra la contraseña almacenada.
        // Por ahora, implementamos una verificación temporal que requiere
        // que el cliente envíe la contraseña original hasheada con el salt.
        
        // Verificar que tenemos los datos necesarios para la autenticación
        if (empty($password_hash) || empty($salt)) {
            SSO_Logger::log( "Datos de autenticación incompletos para '{$username}' desde {$client_url}" );
            return new WP_Error( 'sso_authentication_failed', 'Datos de autenticación incompletos.', array( 'status' => 400 ) );
        }

        // Verificar la contraseña usando el hash recibido del cliente
        if (!$this->verify_password_hash($user, $password_hash, $salt)) {
            SSO_Logger::log( "Contraseña incorrecta para '{$username}' desde {$client_url}" );
            return new WP_Error( 'sso_authentication_failed', 'Nombre de usuario o contraseña incorrectos.', array( 'status' => 401 ) );
        }

        SSO_Logger::log( "Autenticación exitosa para el usuario '{$username}' desde {$client_url}" );

        // Verificar que el usuario tiene permisos para usar SSO
        if (!$this->user_can_sso($user)) {
            SSO_Logger::log( "Usuario '{$user->user_login}' no tiene permisos para SSO desde {$client_url}" );
            return new WP_Error( 'sso_user_not_allowed', 'Usuario no autorizado para SSO.', array( 'status' => 403 ) );
        }

        // Verificar que la cuenta de usuario está activa
        if (!$this->is_user_active($user)) {
            SSO_Logger::log( "Usuario '{$user->user_login}' tiene cuenta inactiva desde {$client_url}" );
            return new WP_Error( 'sso_user_inactive', 'Cuenta de usuario inactiva.', array( 'status' => 403 ) );
        }

        SSO_Logger::log( "Autenticación exitosa para el usuario '{$user->user_login}' desde {$client_url}" );
        
        // Preparar datos del usuario para enviar (incluyendo información del plan)
        $user_data = $this->prepare_user_data($user);

        // Registrar evento de autenticación exitosa
        $this->log_authentication_event($user, $client_url, $user_data['sso_plan']);

        $response = new WP_REST_Response( $user_data, 200 );
        $response->header( 'X-Content-Type-Options', 'nosniff' );
        $response->header( 'X-Frame-Options', 'DENY' );
        return $response;
    }

    /**
     * Preparar datos del usuario incluyendo información del plan de PMS Pro
     * 
     * @param WP_User $user Objeto del usuario
     * @return array Datos del usuario con información del plan
     */
    private function prepare_user_data($user) {
        // Función auxiliar para obtener el rol más alto de un usuario
        $get_highest_role = function( $user_roles ) {
            $priority_roles = ['administrator', 'editor', 'author', 'contributor', 'subscriber'];
            foreach ($priority_roles as $role) {
                if (in_array($role, $user_roles, true)) {
                    return $role;
                }
            }
            // Si no se encuentra ninguno de los prioritarios, devolver el primero que haya o el rol por defecto.
            return !empty($user_roles) ? $user_roles[0] : get_option('default_role', 'subscriber');
        };

        $user_data = array(
            'login'        => $user->user_login,
            'email'        => $user->user_email,
            'display_name' => $user->display_name ?: $user->user_login,
            'first_name'   => $user->first_name ?: '',
            'last_name'    => $user->last_name ?: '',
            'role'         => $get_highest_role($user->roles),
        );

        // Obtener información del plan desde PMS Pro
        $plan_info = $this->get_user_plan_info($user->ID);
        $user_data['sso_plan'] = $plan_info;

        return $user_data;
    }

    /**
     * Obtener información del plan del usuario desde PMS Pro
     * 
     * @param int $user_id ID del usuario
     * @return array Información del plan o array vacío si no tiene plan
     */
    private function get_user_plan_info($user_id) {
        // Si PMS Pro no está activo, devolver información básica
        if (!$this->pms_integration->is_pms_active()) {
            return array(
                'id' => 'default',
                'name' => 'Plan por Defecto',
                'status' => 'active',
                'expiration_date' => '',
                'roles' => array(get_option('default_role', 'subscriber')),
                'capabilities' => array()
            );
        }

        // Obtener plan activo desde PMS Pro
        $active_plan = $this->pms_integration->get_user_active_plan($user_id);

        if (!$active_plan) {
            // Usuario sin plan activo
            return array(
                'id' => 'none',
                'name' => 'Sin Plan',
                'status' => 'none',
                'expiration_date' => '',
                'roles' => array(get_option('default_role', 'subscriber')),
                'capabilities' => array()
            );
        }

        // Formatear información del plan para el SSO
        return array(
            'id' => $active_plan['id'],
            'name' => $active_plan['name'],
            'status' => $active_plan['status'],
            'expiration_date' => $active_plan['expiration_date'],
            'start_date' => $active_plan['start_date'],
            'roles' => $active_plan['roles'],
            'capabilities' => $active_plan['capabilities'],
            'subscription_id' => $active_plan['subscription_id'],
            'price' => $active_plan['price'],
            'duration' => $active_plan['duration'],
            'duration_unit' => $active_plan['duration_unit']
        );
    }

    /**
     * Verificar hash de contraseña recibido del cliente
     * 
     * @param WP_User $user Usuario a verificar
     * @param string $password_hash Hash de contraseña recibido
     * @param string $salt Salt usado para el hash
     * @return bool True si la contraseña es correcta
     */
    private function verify_password_hash($user, $password_hash, $salt) {
        // Implementación de verificación de contraseña refactorizada y reforzada
        $stored_password_hash = $user->user_pass;

        if (empty($password_hash) || empty($salt) || empty($stored_password_hash)) {
            SSO_Logger::log("ERROR: Datos incompletos para verificación de contraseña del usuario {$user->user_login}");
            return false;
        }

        // El cliente debe enviar un hash de la contraseña ingresada por el usuario.
        // Para evitar enviar la contraseña en texto plano, el cliente crea un hash
        // que el host pueda verificar sin conocer la contraseña original.
        //
        // Método de Verificación: Challenge-Response Fortalecido
        // 1. El cliente solicita al usuario su contraseña.
        // 2. El cliente genera un hash PBKDF2 de la contraseña ingresada.
        // 3. El host verifica este hash contra el hash almacenado en la base de datos.

        // Verificación del hash PBKDF2 (método principal y único)
        $verification_hash = hash_pbkdf2('sha256', $stored_password_hash, $salt, 1000, 64);

        if (hash_equals($verification_hash, $password_hash)) {
            SSO_Logger::log("Verificación de contraseña exitosa para usuario {$user->user_login}");
            return true;
        }

        // Log detallado del intento fallido para debugging y seguridad
        SSO_Logger::log("SEGURIDAD: Verificación de contraseña fallida para usuario {$user->user_login}", array(
            'salt_prefix' => substr($salt, 0, 8) . '...',
            'hash_length' => strlen($password_hash),
            'method_used' => 'PBKDF2_challenge_response',
            'user_id' => $user->ID,
            'client_ip' => SSO_Helper::get_client_ip()
        ));

        return false;
    }

    /**
     * Verificar si un usuario puede usar SSO
     */
    private function user_can_sso($user) {
        // Los administradores siempre pueden usar SSO
        if (in_array('administrator', $user->roles)) {
            return true;
        }

        // Verificar si hay restricciones específicas por rol
        $settings = get_option('sso_plugin_settings');
        $allowed_roles = isset($settings['sso_allowed_roles']) ? $settings['sso_allowed_roles'] : array('subscriber', 'contributor', 'author', 'editor', 'administrator');
        
        if (is_string($allowed_roles)) {
            $allowed_roles = explode(',', $allowed_roles);
        }

        // Si PMS Pro está activo, también verificar el estado de la suscripción
        if ($this->pms_integration->is_pms_active()) {
            $subscription_status = $this->pms_integration->get_user_subscription_status($user->ID);
            
            // Permitir usuarios con suscripción activa o sin suscripción (para planes gratuitos)
            if (!in_array($subscription_status, array('active', 'none'))) {
                return false;
            }
        }

        return !empty(array_intersect($user->roles, $allowed_roles));
    }

    /**
     * Verificar si una cuenta de usuario está activa
     */
    private function is_user_active($user) {
        // Verificar si el usuario está bloqueado por spam
        if (function_exists('is_user_spammy') && is_multisite() && is_user_spammy($user)) {
            return false;
        }

        // Verificar metadatos personalizados de activación
        $is_active = get_user_meta($user->ID, 'account_active', true);
        if ($is_active !== '' && !$is_active) {
            return false;
        }

        // Si PMS Pro está activo, verificar el estado de la suscripción
        if ($this->pms_integration->is_pms_active()) {
            $subscription_status = $this->pms_integration->get_user_subscription_status($user->ID);
            
            // Considerar activos a usuarios con suscripción activa o sin suscripción
            if (!in_array($subscription_status, array('active', 'none'))) {
                return false;
            }
        }

        return true;
    }

    /**
     * Registra eventos de autenticación para auditoría (versión mejorada)
     */
    private function log_authentication_event($user, $client_url, $plan_info) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'sso_auth_logs';

        $log_data = array(
            'user_id'    => $user->ID,
            'user_login' => $user->user_login,
            'client_url' => $client_url,
            'timestamp'  => current_time('mysql'),
            'ip_address' => SSO_Helper::get_client_ip(),
            'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field($_SERVER['HTTP_USER_AGENT']) : 'Unknown',
            'plan_id'    => $plan_info['id'],
            'plan_name'  => $plan_info['name']
        );

        $wpdb->insert(
            $table_name,
            $log_data,
            array('%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s')
        );

        // Log de debug mejorado
        SSO_Logger::log("Evento de autenticación SSO exitoso: Usuario '{$user->user_login}' con plan '{$plan_info['name']}' desde {$client_url}");
    }

    /**
     * Endpoint para consultar el estado del plan de un usuario
     * 
     * @param WP_REST_Request $request
     * @return WP_REST_Response|WP_Error
     */
    public function handle_plan_status_request( WP_REST_Request $request ) {
        $settings = get_option('sso_plugin_settings');
        $params = $request->get_params();
        
        $client_secret = $params['client_secret'] ?? '';
        $user_email = $params['user_email'] ?? '';

        // Verificar que este sitio está configurado como Host
        if ( !isset($settings['sso_role']) || 'host' !== $settings['sso_role'] ) {
            return new WP_Error( 'sso_inactive', 'El servicio SSO no está activo en este host.', array( 'status' => 503 ) );
        }

        // Verificar clave secreta
        $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
        if (empty($client_secret) || $client_secret !== $stored_secret) {
            return new WP_Error( 'sso_invalid_secret', 'Clave secreta inválida.', array( 'status' => 401 ) );
        }

        // Validar email
        if (empty($user_email) || !is_email($user_email)) {
            return new WP_Error( 'sso_invalid_email', 'Email de usuario inválido.', array( 'status' => 400 ) );
        }

        // Buscar usuario por email
        $user = get_user_by('email', $user_email);
        if (!$user) {
            return new WP_Error( 'sso_user_not_found', 'Usuario no encontrado.', array( 'status' => 404 ) );
        }

        // Obtener información del plan
        $plan_info = $this->get_user_plan_info($user->ID);

        $response_data = array(
            'user_email' => $user_email,
            'sso_plan' => $plan_info,
            'last_updated' => current_time('mysql')
        );

        SSO_Logger::log("Consulta de estado de plan para usuario '{$user_email}': Plan '{$plan_info['name']}'");

        return new WP_REST_Response( $response_data, 200 );
    }
}
