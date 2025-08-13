<?php

class SSO_Client {

    public function attempt_sso_login( $user, $username, $password ) {
        if ( $user instanceof WP_User || empty( $username ) || empty( $password ) ) {
            return $user;
        }

        $settings = get_option('sso_plugin_settings');

        if ( !isset($settings['sso_role']) || 'client' !== $settings['sso_role'] || empty($settings['sso_host_url']) || empty($settings['sso_secret_key']) ) {
            return $user;
        }

        // Verificar rate limiting por IP
        $client_ip = SSO_Helper::get_client_ip();
        if (!SSO_Rate_Limiter::check_rate_limit($client_ip, 'auth_attempts')) {
            SSO_Logger::log("Rate limit excedido para IP {$client_ip} en intento de SSO");
            return new WP_Error('sso_rate_limited', '<strong>ERROR</strong>: Demasiados intentos de autenticación. Intente más tarde.');
        }

        // Comprobación de seguridad adicional en tiempo de ejecución
        if ( 'https' !== parse_url( $settings['sso_host_url'], PHP_URL_SCHEME ) ) {
            SSO_Logger::log( "CRÍTICO: El intento de SSO fue bloqueado porque la URL del Host no usa HTTPS." );
            return new WP_Error('sso_insecure_host_url', '<strong>ERROR</strong>: La configuración del Host SSO es insegura y ha sido bloqueada. Contacte al administrador.');
        }

        $host_api_url = trailingslashit( $settings['sso_host_url'] ) . 'wp-json/sso/v1/auth';
        
        SSO_Logger::log( "Intento de SSO para el usuario '{$username}' hacia '{$host_api_url}'." );

        // Generar salt único para este intento
        $salt = SSO_Helper::generate_salt();
        $timestamp = time();
        $secret_key = SSO_Helper::sso_decrypt($settings['sso_secret_key']);

        // Implementar verificación de contraseña local primero
        $local_user = get_user_by('login', $username);
        if (!$local_user) {
            $local_user = get_user_by('email', $username);
        }
        
        // Si el usuario existe localmente, verificar contraseña antes de enviar al Host
        if ($local_user && !wp_check_password($password, $local_user->user_pass, $local_user->ID)) {
            SSO_Logger::log("Contraseña incorrecta para usuario local '{$username}'");
            return new WP_Error('sso_authentication_failed', '<strong>ERROR</strong>: Nombre de usuario o contraseña incorrectos.');
        }

        // CORRECCIÓN: Generar hash compatible con la verificación mejorada del Host
        if ($local_user) {
            // Método 1: Hash basado en el hash almacenado de WordPress (compatible con Host)
            $password_hash = hash_pbkdf2('sha256', $local_user->user_pass, $salt, 1000, 64);
        } else {
            // Si no existe localmente, no podemos verificar la contraseña. El host se encargará de esto.
            return $user;
        }

        if ($password_hash === false) {
            SSO_Logger::log("ERROR: No se pudo generar hash de contraseña para usuario '{$username}'");
            return new WP_Error('sso_hash_error', '<strong>ERROR</strong>: Error interno de seguridad.');
        }

        $body = array(
            'username'      => $username,
            'password_hash' => $password_hash,
            'salt'          => $salt,
            'client_secret' => $secret_key,
            'client_url'    => home_url(),
            'timestamp'     => $timestamp,
        );

        // Generar firma HMAC para validar integridad
        $signature = SSO_Helper::generate_hmac_signature($body, $secret_key);
        if ($signature === false) {
            SSO_Logger::log("ERROR: No se pudo generar firma HMAC para usuario '{$username}'");
            return new WP_Error('sso_signature_error', '<strong>ERROR</strong>: Error interno de seguridad.');
        }

        $body['signature'] = $signature;

        $args = array(
            'body'      => $body,
            'timeout'   => 15,
            'sslverify' => true,
            'headers'   => array(
                'Content-Type' => 'application/x-www-form-urlencoded',
                'User-Agent'   => 'SSO-Client/' . MI_SSO_PLUGIN_VERSION,
            ),
        );

        $response = wp_remote_post( $host_api_url, $args );

        if ( is_wp_error( $response ) ) {
            SSO_Logger::log( "Error de conexión con el Host: " . $response->get_error_message() );
            return new WP_Error('sso_connection_failed', '<strong>ERROR</strong>: No se pudo conectar con el servidor de autenticación.');
        }

        $response_code = wp_remote_retrieve_response_code( $response );
        
        if ( 200 !== $response_code ) {
            SSO_Logger::log( "Host devolvió un error ({$response_code}). Se procede con el error de login local." );
            return $user;
        }

        $response_body = wp_remote_retrieve_body( $response );
        $data = json_decode( $response_body, true );

        // Validar que la respuesta JSON es válida
        if (json_last_error() !== JSON_ERROR_NONE || !is_array($data)) {
            SSO_Logger::log( "Error: Respuesta JSON inválida del Host: " . json_last_error_msg() );
            return new WP_Error('sso_invalid_response', '<strong>ERROR</strong>: Respuesta inválida del servidor de autenticación.');
        }

        // Validar que los datos requeridos están presentes
        $required_fields = array('email', 'display_name', 'login');
        $optional_fields = array('first_name', 'last_name', 'sso_plan'); // sso_plan es opcional pero importante

        foreach ($required_fields as $field) {
            if (!isset($data[$field]) || trim($data[$field]) === '') {
                SSO_Logger::log( "Error: Campo requerido '{$field}' faltante o vacío en la respuesta del Host." );
                return new WP_Error('sso_incomplete_data', '<strong>ERROR</strong>: Datos incompletos del servidor de autenticación.');
            }
        }

        // Asegurar que los campos opcionales existen aunque estén vacíos
        foreach ($optional_fields as $field) {
            if (!isset($data[$field])) {
                $data[$field] = ($field === 'sso_plan') ? array() : '';
            }
        }

        // Validar formato del email
        if (!is_email($data['email'])) {
            SSO_Logger::log( "Error: Email inválido en la respuesta del Host: " . $data['email'] );
            return new WP_Error('sso_invalid_email', '<strong>ERROR</strong>: Email inválido del servidor de autenticación.');
        }

        // Sanitizar datos antes de usar
        $data['email'] = sanitize_email($data['email']);
        $data['display_name'] = sanitize_text_field($data['display_name']);
        $data['first_name'] = sanitize_text_field($data['first_name']);
        $data['last_name'] = sanitize_text_field($data['last_name']);
        $data['login'] = sanitize_user($data['login']);
        $data['role'] = isset($data['role']) ? sanitize_key($data['role']) : get_option('default_role', 'subscriber');

        // Procesar información del plan SSO
        $plan_info = $this->process_plan_data($data['sso_plan']);
        $data['sso_plan'] = $plan_info;

        $user_obj = $this->sync_user( $data );

        if ( is_wp_error( $user_obj ) ) {
            SSO_Logger::log( "Error al sincronizar usuario '{$data['email']}': " . $user_obj->get_error_message() );
            return $user_obj;
        }

        return $user_obj;
    }

    /**
     * Procesar y validar datos del plan recibidos del Host
     * 
     * @param array $plan_data Datos del plan del Host
     * @return array Datos del plan procesados y validados
     */
    private function process_plan_data($plan_data) {
        // Valores por defecto si no hay información del plan
        $default_plan = array(
            'id' => 'default',
            'name' => 'Plan por Defecto',
            'status' => 'active',
            'expiration_date' => '',
            'roles' => array(get_option('default_role', 'subscriber')),
            'capabilities' => array()
        );

        if (empty($plan_data) || !is_array($plan_data)) {
            return $default_plan;
        }

        // Sanitizar y validar datos del plan
        $processed_plan = array(
            'id' => isset($plan_data['id']) ? sanitize_key($plan_data['id']) : $default_plan['id'],
            'name' => isset($plan_data['name']) ? sanitize_text_field($plan_data['name']) : $default_plan['name'],
            'status' => isset($plan_data['status']) ? sanitize_key($plan_data['status']) : $default_plan['status'],
            'expiration_date' => isset($plan_data['expiration_date']) ? sanitize_text_field($plan_data['expiration_date']) : '',
            'start_date' => isset($plan_data['start_date']) ? sanitize_text_field($plan_data['start_date']) : '',
            'subscription_id' => isset($plan_data['subscription_id']) ? intval($plan_data['subscription_id']) : 0,
            'roles' => array(),
            'capabilities' => array()
        );

        // Procesar roles
        if (isset($plan_data['roles']) && is_array($plan_data['roles'])) {
            foreach ($plan_data['roles'] as $role) {
                $sanitized_role = sanitize_key($role);
                if (!empty($sanitized_role) && get_role($sanitized_role)) {
                    $processed_plan['roles'][] = $sanitized_role;
                }
            }
        }

        // Si no hay roles válidos, usar el rol por defecto
        if (empty($processed_plan['roles'])) {
            $processed_plan['roles'] = $default_plan['roles'];
        }

        // Procesar capacidades personalizadas
        if (isset($plan_data['capabilities']) && is_array($plan_data['capabilities'])) {
            foreach ($plan_data['capabilities'] as $capability) {
                $sanitized_capability = sanitize_key($capability);
                if (!empty($sanitized_capability)) {
                    $processed_plan['capabilities'][] = $sanitized_capability;
                }
            }
        }

        return $processed_plan;
    }

    private function sync_user( $sso_data ) {
        $user = get_user_by( 'email', $sso_data['email'] );

        if ( $user ) {
            SSO_Logger::log( "Usuario '{$sso_data['email']}' encontrado localmente (ID: {$user->ID}). Iniciando sesión y sincronizando plan." );
            
            $needs_update = false;
            
            // Obtener el rol actual del usuario para comparar
            $current_role = !empty($user->roles) ? $user->roles[0] : '';
            $new_role = $sso_data['role'];

            $update_data = array(
                'ID'           => $user->ID,
                'display_name' => $sso_data['display_name'],
                'first_name'   => $sso_data['first_name'],
                'last_name'    => $sso_data['last_name'],
            );

            // Comprobar si es necesario actualizar los datos básicos del usuario
            if ($user->display_name !== $update_data['display_name'] ||
                $user->first_name !== $update_data['first_name'] ||
                $user->last_name !== $update_data['last_name']) {
                $needs_update = true;
            }

            if ($needs_update) {
                SSO_Logger::log( "Actualizando datos básicos para el usuario '{$sso_data['email']}' (ID: {$user->ID})." );
                $updated_user_id = wp_update_user($update_data);
            
                if ( is_wp_error( $updated_user_id ) ) {
                    SSO_Logger::log( "Error al actualizar el usuario '{$sso_data['email']}': " . $updated_user_id->get_error_message() );
                    return $updated_user_id;
                }
            }

            // Sincronizar roles y capacidades basados en el plan
            $this->sync_user_plan($user->ID, $sso_data['sso_plan']);
            
            $user_id = $user->ID;

        } else {
            SSO_Logger::log( "Usuario '{$sso_data['email']}' no encontrado. Creando nuevo usuario local." );
            
            // Generar un nombre de usuario único si el que viene del Host ya existe
            $username = $sso_data['login'];
            if (username_exists($username)) {
                $username = $username . '_' . wp_rand(100, 999);
            }

            $random_password = wp_generate_password(24, true, true);

            // Usar el primer rol del plan como rol principal para la creación del usuario
            $primary_role = !empty($sso_data['sso_plan']['roles']) ? $sso_data['sso_plan']['roles'][0] : get_option('default_role', 'subscriber');

            $user_data_to_create = array(
                'user_login'   => $username,
                'user_pass'    => $random_password,
                'user_email'   => $sso_data['email'],
                'display_name' => $sso_data['display_name'],
                'first_name'   => $sso_data['first_name'],
                'last_name'    => $sso_data['last_name'],
                'role'         => $primary_role,
            );

            $user_id = wp_insert_user($user_data_to_create);

            if ( is_wp_error( $user_id ) ) {
                SSO_Logger::log( "Error al crear el usuario '{$sso_data['email']}': " . $user_id->get_error_message() );
                return $user_id;
            }

            SSO_Logger::log( "Nuevo usuario '{$sso_data['email']}' creado con ID: {$user_id}." );

            // Sincronizar roles y capacidades completos del plan para el nuevo usuario
            $this->sync_user_plan($user_id, $sso_data['sso_plan']);
        }

        // Validar que el usuario existe antes de crear el objeto WP_User
        $final_user = get_user_by('id', $user_id);
        if (!$final_user) {
            SSO_Logger::log( "Error crítico: No se pudo recuperar el usuario después de sincronizar." );
            return new WP_Error('sso_user_sync_failed', '<strong>ERROR</strong>: Error interno al sincronizar usuario.');
        }

        return $final_user;
    }

    /**
     * Sincronizar roles y capacidades del usuario basados en su plan
     * 
     * @param int $user_id ID del usuario
     * @param array $plan_info Información del plan del usuario
     */
    private function sync_user_plan($user_id, $plan_info) {
        $user = new WP_User($user_id);
        
        if (!$user->exists()) {
            SSO_Logger::log("Error: Usuario con ID {$user_id} no existe para sincronización de plan.");
            return;
        }

        // Guardar metadatos del plan para referencia
        $this->save_plan_metadata($user_id, $plan_info);

        // Sincronizar roles
        $this->sync_user_roles($user, $plan_info['roles']);

        // Sincronizar capacidades personalizadas
        $this->sync_user_capabilities($user, $plan_info['capabilities']);

        // Registrar la sincronización
        $this->log_plan_sync($user_id, $plan_info);

        SSO_Logger::log("Plan '{$plan_info['name']}' sincronizado para usuario ID {$user_id}");
    }

    /**
     * Sincronizar roles del usuario
     * 
     * @param WP_User $user Objeto del usuario
     * @param array $plan_roles Roles del plan
     */
    private function sync_user_roles($user, $plan_roles) {
        // Obtener configuración de sincronización de roles
        $settings = get_option('sso_plugin_settings');
        $preserve_admin_roles = isset($settings['sso_preserve_admin_roles']) ? $settings['sso_preserve_admin_roles'] : true;

        // Roles que no se deben eliminar nunca
        $protected_roles = array('administrator', 'super_admin');
        
        if ($preserve_admin_roles) {
            $protected_roles = array_merge($protected_roles, array('editor'));
        }

        // Eliminar roles existentes que no están en el plan (excepto los protegidos)
        foreach ($user->roles as $current_role) {
            if (!in_array($current_role, $protected_roles) && !in_array($current_role, $plan_roles)) {
                $user->remove_role($current_role);
                SSO_Logger::log("Rol '{$current_role}' eliminado del usuario ID {$user->ID}");
            }
        }

        // Añadir roles del plan que el usuario no tiene
        foreach ($plan_roles as $plan_role) {
            if (!in_array($plan_role, $user->roles)) {
                // Verificar que el rol existe en este sitio
                if (get_role($plan_role)) {
                    $user->add_role($plan_role);
                    SSO_Logger::log("Rol '{$plan_role}' añadido al usuario ID {$user->ID}");
                } else {
                    SSO_Logger::log("Advertencia: Rol '{$plan_role}' no existe en este sitio. Creando rol básico.");
                    $this->create_missing_role($plan_role);
                    $user->add_role($plan_role);
                }
            }
        }

        // Asegurar que el usuario tenga al menos un rol
        if (empty($user->roles)) {
            $default_role = get_option('default_role', 'subscriber');
            $user->set_role($default_role);
            SSO_Logger::log("Rol por defecto '{$default_role}' asignado al usuario ID {$user->ID}");
        }
    }

    /**
     * Sincronizar capacidades personalizadas del usuario
     * 
     * @param WP_User $user Objeto del usuario
     * @param array $plan_capabilities Capacidades del plan
     */
    private function sync_user_capabilities($user, $plan_capabilities) {
        // Obtener capacidades personalizadas actuales del usuario
        $current_custom_caps = $this->get_user_custom_capabilities($user);

        // Eliminar capacidades personalizadas que no están en el plan
        foreach ($current_custom_caps as $cap) {
            if (!in_array($cap, $plan_capabilities)) {
                $user->remove_cap($cap);
                SSO_Logger::log("Capacidad '{$cap}' eliminada del usuario ID {$user->ID}");
            }
        }

        // Añadir capacidades del plan que el usuario no tiene
        foreach ($plan_capabilities as $capability) {
            if (!$user->has_cap($capability)) {
                $user->add_cap($capability, true);
                SSO_Logger::log("Capacidad '{$capability}' añadida al usuario ID {$user->ID}");
            }
        }
    }

    /**
     * Obtener capacidades personalizadas del usuario (no las de roles estándar)
     * 
     * @param WP_User $user Objeto del usuario
     * @return array Lista de capacidades personalizadas
     */
    private function get_user_custom_capabilities($user) {
        $custom_caps = array();
        $standard_caps = array(
            'read', 'edit_posts', 'delete_posts', 'publish_posts', 'upload_files',
            'edit_pages', 'delete_pages', 'publish_pages', 'edit_others_posts',
            'edit_others_pages', 'delete_others_posts', 'delete_others_pages',
            'manage_categories', 'manage_links', 'moderate_comments',
            'edit_users', 'list_users', 'delete_users', 'create_users',
            'manage_options', 'activate_plugins', 'edit_plugins', 'install_plugins',
            'delete_plugins', 'edit_themes', 'install_themes', 'delete_themes',
            'switch_themes', 'edit_theme_options'
        );

        foreach ($user->allcaps as $cap => $value) {
            if ($value && !in_array($cap, $standard_caps) && strpos($cap, 'level_') !== 0) {
                $custom_caps[] = $cap;
            }
        }

        return $custom_caps;
    }

    /**
     * Crear un rol faltante con capacidades básicas
     * 
     * @param string $role_name Nombre del rol a crear
     */
    private function create_missing_role($role_name) {
        // Crear rol con capacidades básicas
        $basic_capabilities = array(
            'read' => true,
        );

        add_role(
            $role_name,
            ucwords(str_replace('_', ' ', $role_name)),
            $basic_capabilities
        );

        SSO_Logger::log("Rol '{$role_name}' creado automáticamente con capacidades básicas.");
    }

    /**
     * Guardar metadatos del plan en el usuario
     * 
     * @param int $user_id ID del usuario
     * @param array $plan_info Información del plan
     */
    private function save_plan_metadata($user_id, $plan_info) {
        update_user_meta($user_id, '_sso_synced_plan_id', $plan_info['id']);
        update_user_meta($user_id, '_sso_synced_plan_name', $plan_info['name']);
        update_user_meta($user_id, '_sso_synced_plan_status', $plan_info['status']);
        update_user_meta($user_id, '_sso_synced_plan_expiration', $plan_info['expiration_date']);
        update_user_meta($user_id, '_sso_last_sync_timestamp', current_time('mysql'));
        
        // Guardar roles y capacidades sincronizados para referencia
        update_user_meta($user_id, '_sso_synced_roles', $plan_info['roles']);
        update_user_meta($user_id, '_sso_synced_capabilities', $plan_info['capabilities']);
    }

    /**
     * Registrar evento de sincronización de plan
     * 
     * @param int $user_id ID del usuario
     * @param array $plan_info Información del plan
     */
    private function log_plan_sync($user_id, $plan_info) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'sso_plan_sync_log';

        $log_data = array(
            'user_id' => $user_id,
            'client_url' => home_url(),
            'plan_id' => $plan_info['id'],
            'plan_name' => $plan_info['name'],
            'roles_synced' => json_encode($plan_info['roles']),
            'capabilities_synced' => json_encode($plan_info['capabilities']),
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

    /**
     * Consultar el estado del plan de un usuario en el Host
     * 
     * @param string $user_email Email del usuario
     * @return array|false Información del plan o false en caso de error
     */
    public function query_user_plan_status($user_email) {
        $settings = get_option('sso_plugin_settings');

        if (empty($settings['sso_host_url']) || empty($settings['sso_secret_key'])) {
            return false;
        }

        $host_api_url = trailingslashit($settings['sso_host_url']) . 'wp-json/sso/v1/plan-status';

        $body = array(
            'user_email' => $user_email,
            'client_secret' => SSO_Helper::sso_decrypt($settings['sso_secret_key']),
        );

        $args = array(
            'body' => $body,
            'timeout' => 10,
            'sslverify' => true,
        );

        $response = wp_remote_get($host_api_url, $args);

        if (is_wp_error($response)) {
            SSO_Logger::log("Error al consultar estado del plan para {$user_email}: " . $response->get_error_message());
            return false;
        }

        $response_code = wp_remote_retrieve_response_code($response);
        if ($response_code !== 200) {
            SSO_Logger::log("Host devolvió error {$response_code} al consultar plan para {$user_email}");
            return false;
        }

        $response_body = wp_remote_retrieve_body($response);
        $data = json_decode($response_body, true);

        if (json_last_error() !== JSON_ERROR_NONE || !isset($data['sso_plan'])) {
            SSO_Logger::log("Respuesta inválida del Host al consultar plan para {$user_email}");
            return false;
        }

        return $data['sso_plan'];
    }
}

