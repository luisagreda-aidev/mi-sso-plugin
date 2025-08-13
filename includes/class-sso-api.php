<?php

class SSO_Api {

    public function register_routes() {
        $settings = get_option('sso_plugin_settings');
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';

        // Registrar rutas según el rol del sitio
        if ('host' === $role) {
            // Endpoints para el Host
            register_rest_route('sso/v1', '/auth', array(
                'methods' => 'POST',
                'callback' => array($this, 'handle_host_authentication'),
                'permission_callback' => '__return_true',
                'args' => array(
                    'username' => array(
                        'required' => true,
                        'type' => 'string',
                        'sanitize_callback' => 'sanitize_user',
                    ),
                    'password' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                    'client_secret' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                    'client_url' => array(
                        'required' => true,
                        'type' => 'string',
                        'sanitize_callback' => 'esc_url_raw',
                    ),
                ),
            ));

            // Nuevo endpoint para consultar estado de plan
            register_rest_route('sso/v1', '/plan-status', array(
                'methods' => 'GET',
                'callback' => array($this, 'handle_plan_status_request'),
                'permission_callback' => '__return_true',
                'args' => array(
                    'user_email' => array(
                        'required' => true,
                        'type' => 'string',
                        'sanitize_callback' => 'sanitize_email',
                        'validate_callback' => 'is_email',
                    ),
                    'client_secret' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                ),
            ));

            // Endpoint para obtener información de todos los planes disponibles
            register_rest_route('sso/v1', '/plans', array(
                'methods' => 'GET',
                'callback' => array($this, 'handle_plans_list_request'),
                'permission_callback' => '__return_true',
                'args' => array(
                    'client_secret' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                ),
            ));

            // Endpoint para webhooks de notificación de cambios de plan
            register_rest_route('sso/v1', '/notify-plan-change', array(
                'methods' => 'POST',
                'callback' => array($this, 'handle_plan_change_notification'),
                'permission_callback' => '__return_true',
                'args' => array(
                    'user_id' => array(
                        'required' => true,
                        'type' => 'integer',
                    ),
                    'plan_id' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                    'action' => array(
                        'required' => true,
                        'type' => 'string',
                        'enum' => array('updated', 'cancelled', 'expired', 'activated'),
                    ),
                    'client_secret' => array(
                        'required' => true,
                        'type' => 'string',
                    ),
                ),
            ));
        }

        // Endpoints para todos los sitios (Host y Cliente) para SLO
        register_rest_route('sso/v1', '/logout', array(
            'methods' => 'POST',
            'callback' => array($this, 'handle_slo_request'),
            'permission_callback' => '__return_true',
            'args' => array(
                'user_email' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_email',
                ),
                'client_secret' => array(
                    'required' => true,
                    'type' => 'string',
                ),
                'initiator_url' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'esc_url_raw',
                ),
            ),
        ));

        // Endpoint para verificar conectividad y estado del SSO
        register_rest_route('sso/v1', '/status', array(
            'methods' => 'GET',
            'callback' => array($this, 'handle_status_request'),
            'permission_callback' => '__return_true',
            'args' => array(
                'client_secret' => array(
                    'required' => false,
                    'type' => 'string',
                ),
            ),
        ));

        // Endpoint para sincronización de roles (para sitios Cliente)
        register_rest_route('sso/v1', '/sync-role', array(
            'methods' => 'POST',
            'callback' => array($this, 'handle_role_sync_request'),
            'permission_callback' => '__return_true',
            'args' => array(
                'user_email' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_email',
                    'validate_callback' => 'is_email',
                ),
                'user_login' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_user',
                ),
                'new_role' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_key',
                ),
                'plan_id' => array(
                    'required' => true,
                    'type' => 'string',
                ),
                'plan_name' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_text_field',
                ),
                'action' => array(
                    'required' => true,
                    'type' => 'string',
                    'sanitize_callback' => 'sanitize_key',
                ),
                'host_secret' => array(
                    'required' => true,
                    'type' => 'string',
                ),
                'timestamp' => array(
                    'required' => true,
                    'type' => 'string',
                ),
            ),
        ));
    }

    /**
     * Manejar autenticación en el Host
     */
    public function handle_host_authentication($request) {
        // Verificar rate limiting por IP
        $client_ip = SSO_Helper::get_client_ip();
        if (!SSO_Rate_Limiter::check_ip_rate_limit('auth_attempts')) {
            SSO_Logger::log("Autenticación bloqueada por rate limiting para IP: {$client_ip}");
            return new WP_Error('sso_rate_limited', 'Demasiados intentos de autenticación. Intente más tarde.', array('status' => 429));
        }

        // Verificar que el request viene de un origen autorizado
        $params = $request->get_params();
        $client_url = $params['client_url'] ?? '';
        
        if (!$this->is_authorized_client($client_url)) {
            SSO_Rate_Limiter::record_attempt($client_ip, 'auth_attempts');
            SSO_Logger::log("Intento de autenticación desde cliente no autorizado: {$client_url}");
            return new WP_Error('sso_unauthorized_client', 'Cliente no autorizado.', array('status' => 403));
        }

        $host = new SSO_Host();
        return $host->handle_authentication($request);
    }

    /**
     * Verificar si un cliente está autorizado
     * 
     * @param string $client_url URL del cliente
     * @return bool True si está autorizado
     */
    private function is_authorized_client($client_url) {
        if (empty($client_url)) {
            return false;
        }

        $settings = get_option('sso_plugin_settings');
        $allowed_clients_raw = isset($settings['sso_allowed_clients']) ? $settings['sso_allowed_clients'] : '';
        $allowed_clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));

        if (empty($allowed_clients_list)) {
            return false;
        }

        // Normalizar URLs para comparación
        $normalized_client = SSO_Helper::normalize_url($client_url);
        
        foreach ($allowed_clients_list as $allowed_url) {
            $normalized_allowed = SSO_Helper::normalize_url($allowed_url);
            if ($normalized_client === $normalized_allowed) {
                return true;
            }
        }

        return false;
    }

    /**
     * Manejar solicitud de estado de plan
     */
    public function handle_plan_status_request($request) {
        // Verificar rate limiting
        $client_ip = SSO_Helper::get_client_ip();
        if (!SSO_Rate_Limiter::check_ip_rate_limit('api_requests')) {
            SSO_Logger::log("Solicitud de estado de plan bloqueada por rate limiting para IP: {$client_ip}");
            return new WP_Error('sso_rate_limited', 'Demasiadas solicitudes. Intente más tarde.', array('status' => 429));
        }

        $host = new SSO_Host();
        return $host->handle_plan_status_request($request);
    }

    /**
     * Manejar solicitud de lista de planes disponibles
     */
    public function handle_plans_list_request($request) {
        $settings = get_option('sso_plugin_settings');
        $params = $request->get_params();
        
        $client_secret = $params['client_secret'] ?? '';

        // Verificar que este sitio está configurado como Host
        if (!isset($settings['sso_role']) || 'host' !== $settings['sso_role']) {
            return new WP_Error('sso_inactive', 'El servicio SSO no está activo en este host.', array('status' => 503));
        }

        // Verificar clave secreta
        $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
        if (empty($client_secret) || $client_secret !== $stored_secret) {
            return new WP_Error('sso_invalid_secret', 'Clave secreta inválida.', array('status' => 401));
        }

        // Obtener planes desde PMS Pro
        $pms_integration = new SSO_PMS_Integration();
        $plans = $pms_integration->get_all_plans();

        $response_data = array(
            'plans' => $plans,
            'total_plans' => count($plans),
            'timestamp' => current_time('mysql')
        );

        SSO_Logger::log("Lista de planes solicitada. Total de planes: " . count($plans));

        return new WP_REST_Response($response_data, 200);
    }

    /**
     * Manejar notificación de cambio de plan (webhook)
     */
    public function handle_plan_change_notification($request) {
        $settings = get_option('sso_plugin_settings');
        $params = $request->get_params();
        
        $client_secret = $params['client_secret'] ?? '';
        $user_id = $params['user_id'] ?? 0;
        $plan_id = $params['plan_id'] ?? '';
        $action = $params['action'] ?? '';

        // Verificar que este sitio está configurado como Host
        if (!isset($settings['sso_role']) || 'host' !== $settings['sso_role']) {
            return new WP_Error('sso_inactive', 'El servicio SSO no está activo en este host.', array('status' => 503));
        }

        // Verificar clave secreta
        $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
        if (empty($client_secret) || $client_secret !== $stored_secret) {
            return new WP_Error('sso_invalid_secret', 'Clave secreta inválida.', array('status' => 401));
        }

        // Validar datos
        if (empty($user_id) || empty($plan_id) || empty($action)) {
            return new WP_Error('sso_invalid_data', 'Datos de notificación incompletos.', array('status' => 400));
        }

        // Procesar la notificación
        $this->process_plan_change_notification($user_id, $plan_id, $action);

        $response_data = array(
            'status' => 'success',
            'message' => 'Notificación de cambio de plan procesada',
            'user_id' => $user_id,
            'plan_id' => $plan_id,
            'action' => $action,
            'timestamp' => current_time('mysql')
        );

        return new WP_REST_Response($response_data, 200);
    }

    /**
     * Procesar notificación de cambio de plan
     */
    private function process_plan_change_notification($user_id, $plan_id, $action) {
        SSO_Logger::log("Notificación de cambio de plan recibida: Usuario {$user_id}, Plan {$plan_id}, Acción {$action}");

        // Obtener lista de clientes autorizados para notificar
        $settings = get_option('sso_plugin_settings');
        $allowed_clients_raw = isset($settings['sso_allowed_clients']) ? $settings['sso_allowed_clients'] : '';
        $allowed_clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));

        if (empty($allowed_clients_list)) {
            SSO_Logger::log("No hay clientes configurados para notificar del cambio de plan.");
            return;
        }

        // Obtener información del usuario
        $user = get_user_by('id', $user_id);
        if (!$user) {
            SSO_Logger::log("Usuario con ID {$user_id} no encontrado para notificación de cambio de plan.");
            return;
        }

        // Notificar a cada cliente autorizado
        foreach ($allowed_clients_list as $client_url) {
            $this->notify_client_of_plan_change($client_url, $user->user_email, $plan_id, $action);
        }
    }

    /**
     * Notificar a un cliente específico sobre el cambio de plan
     */
    private function notify_client_of_plan_change($client_url, $user_email, $plan_id, $action) {
        $settings = get_option('sso_plugin_settings');
        $secret_key = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';

        $notification_url = trailingslashit($client_url) . 'wp-json/sso/v1/plan-update-notification';

        $body = array(
            'user_email' => $user_email,
            'plan_id' => $plan_id,
            'action' => $action,
            'host_secret' => $secret_key,
            'timestamp' => current_time('mysql')
        );

        $args = array(
            'body' => $body,
            'timeout' => 10,
            'sslverify' => true,
        );

        $response = wp_remote_post($notification_url, $args);

        if (is_wp_error($response)) {
            SSO_Logger::log("Error al notificar cambio de plan a {$client_url}: " . $response->get_error_message());
        } else {
            $response_code = wp_remote_retrieve_response_code($response);
            if ($response_code === 200) {
                SSO_Logger::log("Cambio de plan notificado exitosamente a {$client_url} para usuario {$user_email}");
            } else {
                SSO_Logger::log("Error al notificar cambio de plan a {$client_url}: Código de respuesta {$response_code}");
            }
        }
    }

    /**
     * Manejar solicitud de Single Log-Out
     */
    public function handle_slo_request($request) {
        $logout_handler = new SSO_Logout_Handler();
        return $logout_handler->handle_slo_request($request);
    }

    /**
     * Manejar solicitud de estado del sistema SSO
     */
    public function handle_status_request($request) {
        $settings = get_option('sso_plugin_settings');
        $params = $request->get_params();
        
        $client_secret = $params['client_secret'] ?? '';
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : 'not_configured';

        // Información básica del estado (sin autenticación)
        $status_data = array(
            'plugin_version' => MI_SSO_PLUGIN_VERSION,
            'role' => $role,
            'wordpress_version' => get_bloginfo('version'),
            'site_url' => home_url(),
            'timestamp' => current_time('mysql'),
            'status' => 'active'
        );

        // Información adicional si se proporciona la clave secreta correcta
        if (!empty($client_secret)) {
            $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
            
            if ($client_secret === $stored_secret) {
                $status_data['authenticated'] = true;
                
                if ($role === 'host') {
                    // Información específica del Host
                    $pms_integration = new SSO_PMS_Integration();
                    $status_data['pms_active'] = $pms_integration->is_pms_active();
                    $status_data['total_plans'] = count($pms_integration->get_all_plans());
                    
                    $allowed_clients_raw = isset($settings['sso_allowed_clients']) ? $settings['sso_allowed_clients'] : '';
                    $allowed_clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));
                    $status_data['configured_clients'] = count($allowed_clients_list);
                    
                } elseif ($role === 'client') {
                    // Información específica del Cliente
                    $status_data['host_url'] = isset($settings['sso_host_url']) ? $settings['sso_host_url'] : '';
                    $status_data['host_configured'] = !empty($settings['sso_host_url']);
                }
                
                $status_data['slo_enabled'] = isset($settings['sso_slo_enabled']) ? $settings['sso_slo_enabled'] : false;
            } else {
                $status_data['authenticated'] = false;
                $status_data['error'] = 'Clave secreta inválida';
            }
        } else {
            $status_data['authenticated'] = false;
        }

        return new WP_REST_Response($status_data, 200);
    }

    /**
     * Manejar solicitud de sincronización de roles desde el Host
     */
    public function handle_role_sync_request($request) {
        $settings = get_option('sso_plugin_settings');
        $params = $request->get_params();
        
        // Verificar que este sitio está configurado como Cliente
        if (!isset($settings['sso_role']) || 'client' !== $settings['sso_role']) {
            return new WP_Error('sso_not_client', 'Este sitio no está configurado como Cliente SSO.', array('status' => 403));
        }

        // Verificar clave secreta del Host
        $stored_secret = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';
        $host_secret = $params['host_secret'] ?? '';
        
        if (empty($host_secret) || $host_secret !== $stored_secret) {
            SSO_Logger::log("Sincronización de rol rechazada: clave secreta inválida");
            return new WP_Error('sso_invalid_secret', 'Clave secreta inválida.', array('status' => 401));
        }

        // Validar timestamp para prevenir replay attacks
        $timestamp = strtotime($params['timestamp']);
        if (!SSO_Helper::validate_timestamp($timestamp)) {
            SSO_Logger::log("Sincronización de rol rechazada: timestamp inválido");
            return new WP_Error('sso_invalid_timestamp', 'Timestamp inválido o expirado.', array('status' => 401));
        }

        // Extraer datos de sincronización
        $user_email = $params['user_email'];
        $user_login = $params['user_login'];
        $new_role = $params['new_role'];
        $plan_id = $params['plan_id'];
        $plan_name = $params['plan_name'];
        $action = $params['action'];

        // Buscar usuario por email
        $user = get_user_by('email', $user_email);
        if (!$user) {
            // Si no existe, intentar crear el usuario
            $user = $this->create_user_from_sync_data($user_email, $user_login, $new_role);
            if (is_wp_error($user)) {
                return $user;
            }
        }

        // Aplicar sincronización de rol
        $sync_result = $this->apply_role_sync($user, $new_role, $plan_id, $plan_name, $action);
        
        if (is_wp_error($sync_result)) {
            return $sync_result;
        }

        // Registrar evento de sincronización exitosa
        $this->log_role_sync_received($user->ID, $new_role, $plan_id, $plan_name, $action);

        $response_data = array(
            'status' => 'success',
            'message' => 'Rol sincronizado exitosamente',
            'user_id' => $user->ID,
            'user_email' => $user_email,
            'new_role' => $new_role,
            'plan_name' => $plan_name,
            'action' => $action,
            'timestamp' => current_time('mysql')
        );

        SSO_Logger::log("Rol sincronizado exitosamente para usuario {$user_email}: {$new_role} (acción: {$action})");

        return new WP_REST_Response($response_data, 200);
    }

    /**
     * Crear usuario desde datos de sincronización
     */
    private function create_user_from_sync_data($user_email, $user_login, $role) {
        // Verificar si el nombre de usuario ya existe
        if (username_exists($user_login)) {
            $user_login = $user_login . '_' . wp_rand(100, 999);
        }

        $random_password = wp_generate_password(24, true, true);

        $user_data = array(
            'user_login' => $user_login,
            'user_pass' => $random_password,
            'user_email' => $user_email,
            'display_name' => $user_login,
            'role' => $role,
        );

        $user_id = wp_insert_user($user_data);

        if (is_wp_error($user_id)) {
            SSO_Logger::log("Error creando usuario desde sincronización: " . $user_id->get_error_message());
            return new WP_Error('sso_user_creation_failed', 'No se pudo crear el usuario: ' . $user_id->get_error_message(), array('status' => 500));
        }

        SSO_Logger::log("Usuario creado desde sincronización: {$user_email} (ID: {$user_id})");
        
        return get_user_by('id', $user_id);
    }

    /**
     * Aplicar sincronización de rol
     */
    private function apply_role_sync($user, $new_role, $plan_id, $plan_name, $action) {
        $settings = get_option('sso_plugin_settings');
        $preserve_admin = isset($settings['sso_preserve_admin_roles']) ? $settings['sso_preserve_admin_roles'] : true;

        // Preservar roles de administrador si está configurado
        if ($preserve_admin && in_array('administrator', $user->roles)) {
            SSO_Logger::log("Preservando rol de administrador para usuario {$user->ID} durante sincronización");
            return true;
        }

        // Verificar si el rol existe, si no, crearlo
        if (!get_role($new_role)) {
            $this->create_role_from_sync($new_role);
        }

        // Remover roles existentes (excepto administrativos)
        $protected_roles = array('administrator', 'super_admin');
        foreach ($user->roles as $current_role) {
            if (!in_array($current_role, $protected_roles)) {
                $user->remove_role($current_role);
            }
        }

        // Asignar nuevo rol
        $user->add_role($new_role);

        // Guardar metadatos del plan sincronizado
        update_user_meta($user->ID, '_sso_synced_plan_id', $plan_id);
        update_user_meta($user->ID, '_sso_synced_plan_name', $plan_name);
        update_user_meta($user->ID, '_sso_last_sync_timestamp', current_time('mysql'));
        update_user_meta($user->ID, '_sso_last_sync_action', $action);

        return true;
    }

    /**
     * Crear rol desde sincronización
     */
    private function create_role_from_sync($role_name) {
        $role_capabilities = array(
            'read' => true,
        );

        // Capacidades específicas según el tipo de rol
        if (strpos($role_name, 'premium') !== false) {
            $role_capabilities['access_premium_content'] = true;
            $role_capabilities['view_premium_reports'] = true;
            $role_capabilities['upload_files'] = true;
        } elseif (strpos($role_name, 'basic') !== false) {
            $role_capabilities['access_basic_content'] = true;
        }

        add_role(
            $role_name,
            ucwords(str_replace('_', ' ', $role_name)),
            $role_capabilities
        );

        SSO_Logger::log("Rol '{$role_name}' creado automáticamente desde sincronización");
    }

    /**
     * Registrar evento de sincronización recibida
     */
    private function log_role_sync_received($user_id, $role, $plan_id, $plan_name, $action) {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_plan_sync_log';
        
        $log_data = array(
            'user_id' => $user_id,
            'client_url' => home_url(),
            'plan_id' => $plan_id,
            'plan_name' => $plan_name,
            'roles_synced' => json_encode(array($role)),
            'capabilities_synced' => json_encode(array()),
            'sync_timestamp' => current_time('mysql'),
            'sync_status' => 'success',
            'error_message' => ''
        );

        $wpdb->insert(
            $table_name,
            $log_data,
            array('%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s')
        );
    }
}

