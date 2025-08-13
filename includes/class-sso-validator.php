<?php

/**
 * Clase de validación y sanitización para el sistema SSO
 * Centraliza todas las validaciones de seguridad y datos
 */
class SSO_Validator {

    /**
     * Validar configuración completa del plugin
     * 
     * @param array $settings Configuraciones del plugin
     * @return array Array con errores encontrados
     */
    public static function validate_plugin_settings($settings) {
        $errors = array();
        
        // Validar rol del sitio
        if (empty($settings['sso_role']) || !in_array($settings['sso_role'], array('host', 'client'))) {
            $errors[] = 'El rol del sitio debe ser "host" o "client"';
        }
        
        // Validar clave secreta
        $secret_validation = self::validate_secret_key($settings['sso_secret_key'] ?? '');
        if (!$secret_validation['valid']) {
            $errors = array_merge($errors, $secret_validation['errors']);
        }
        
        // Validaciones específicas para Host
        if (isset($settings['sso_role']) && $settings['sso_role'] === 'host') {
            $host_errors = self::validate_host_settings($settings);
            $errors = array_merge($errors, $host_errors);
        }
        
        // Validaciones específicas para Cliente
        if (isset($settings['sso_role']) && $settings['sso_role'] === 'client') {
            $client_errors = self::validate_client_settings($settings);
            $errors = array_merge($errors, $client_errors);
        }
        
        return $errors;
    }
    
    /**
     * Validar clave secreta
     * 
     * @param string $secret_key Clave secreta (puede estar cifrada)
     * @return array Resultado de validación
     */
    public static function validate_secret_key($secret_key) {
        $result = array('valid' => false, 'errors' => array(), 'warnings' => array());
        
        if (empty($secret_key)) {
            $result['errors'][] = 'La clave secreta es requerida';
            return $result;
        }
        
        // Intentar descifrar si está cifrada
        $decrypted_key = SSO_Helper::sso_decrypt($secret_key);
        if ($decrypted_key === false) {
            // Si no se puede descifrar, asumir que es texto plano
            $decrypted_key = $secret_key;
        }
        
        // Validar longitud mínima
        if (strlen($decrypted_key) < 32) {
            $result['errors'][] = 'La clave secreta debe tener al menos 32 caracteres';
        }
        
        // Validar complejidad
        $complexity_check = self::check_password_complexity($decrypted_key);
        if (!$complexity_check['valid']) {
            $result['warnings'] = array_merge($result['warnings'], $complexity_check['warnings']);
        }
        
        // Verificar caracteres válidos
        if (!preg_match('/^[a-zA-Z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?]+$/', $decrypted_key)) {
            $result['errors'][] = 'La clave secreta contiene caracteres no válidos';
        }
        
        $result['valid'] = empty($result['errors']);
        return $result;
    }
    
    /**
     * Validar configuraciones específicas del Host
     * 
     * @param array $settings Configuraciones
     * @return array Errores encontrados
     */
    private static function validate_host_settings($settings) {
        $errors = array();
        
        // Validar clientes autorizados
        $allowed_clients = $settings['sso_allowed_clients'] ?? '';
        if (empty(trim($allowed_clients))) {
            $errors[] = 'Debe configurar al menos un cliente autorizado';
        } else {
            $client_urls = array_filter(array_map('trim', explode("\n", $allowed_clients)));
            foreach ($client_urls as $url) {
                if (!filter_var($url, FILTER_VALIDATE_URL)) {
                    $errors[] = "URL de cliente inválida: {$url}";
                }
                
                if (parse_url($url, PHP_URL_SCHEME) !== 'https') {
                    $errors[] = "El cliente {$url} debe usar HTTPS";
                }
            }
        }
        
        // Validar roles permitidos
        $allowed_roles = $settings['sso_allowed_roles'] ?? array();
        if (empty($allowed_roles)) {
            $errors[] = 'Debe seleccionar al menos un rol permitido para SSO';
        }
        
        return $errors;
    }
    
    /**
     * Validar configuraciones específicas del Cliente
     * 
     * @param array $settings Configuraciones
     * @return array Errores encontrados
     */
    private static function validate_client_settings($settings) {
        $errors = array();
        
        // Validar URL del Host
        $host_url = $settings['sso_host_url'] ?? '';
        if (empty($host_url)) {
            $errors[] = 'La URL del Host es requerida';
        } else {
            if (!filter_var($host_url, FILTER_VALIDATE_URL)) {
                $errors[] = 'La URL del Host no es válida';
            }
            
            if (parse_url($host_url, PHP_URL_SCHEME) !== 'https') {
                $errors[] = 'La URL del Host debe usar HTTPS';
            }
            
            // Verificar que no sea la misma URL que el sitio actual
            if (rtrim($host_url, '/') === rtrim(home_url(), '/')) {
                $errors[] = 'La URL del Host no puede ser la misma que este sitio';
            }
        }
        
        return $errors;
    }
    
    /**
     * Verificar complejidad de contraseña/clave
     * 
     * @param string $password Contraseña a verificar
     * @return array Resultado de verificación
     */
    public static function check_password_complexity($password) {
        $result = array('valid' => true, 'warnings' => array(), 'score' => 0);
        
        $checks = array(
            'length' => strlen($password) >= 12,
            'uppercase' => preg_match('/[A-Z]/', $password),
            'lowercase' => preg_match('/[a-z]/', $password),
            'numbers' => preg_match('/[0-9]/', $password),
            'special' => preg_match('/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/', $password),
            'no_common' => !self::is_common_password($password)
        );
        
        $score = array_sum($checks);
        $result['score'] = $score;
        
        if (!$checks['length']) {
            $result['warnings'][] = 'Se recomienda una longitud de al menos 12 caracteres';
        }
        
        if (!$checks['uppercase']) {
            $result['warnings'][] = 'Se recomienda incluir letras mayúsculas';
        }
        
        if (!$checks['lowercase']) {
            $result['warnings'][] = 'Se recomienda incluir letras minúsculas';
        }
        
        if (!$checks['numbers']) {
            $result['warnings'][] = 'Se recomienda incluir números';
        }
        
        if (!$checks['special']) {
            $result['warnings'][] = 'Se recomienda incluir caracteres especiales';
        }
        
        if (!$checks['no_common']) {
            $result['warnings'][] = 'Esta clave es muy común, considere usar una más única';
        }
        
        // Considerar válida si tiene al menos 4 de 6 criterios
        $result['valid'] = $score >= 4;
        
        return $result;
    }
    
    /**
     * Verificar si una contraseña está en la lista de contraseñas comunes
     * 
     * @param string $password Contraseña a verificar
     * @return bool True si es común
     */
    private static function is_common_password($password) {
        $common_passwords = array(
            'password', '123456', '123456789', 'qwerty', 'abc123',
            'password123', 'admin', 'letmein', 'welcome', 'monkey',
            'dragon', 'master', 'shadow', 'superman', 'michael',
            'football', 'baseball', 'liverpool', 'jordan', 'princess'
        );
        
        return in_array(strtolower($password), $common_passwords);
    }
    
    /**
     * Validar datos de autenticación SSO
     * 
     * @param array $auth_data Datos de autenticación
     * @return array Resultado de validación
     */
    public static function validate_auth_data($auth_data) {
        $result = array('valid' => true, 'errors' => array());
        
        // Campos requeridos
        $required_fields = array('username', 'password_hash', 'salt', 'client_secret', 'client_url', 'timestamp', 'signature');
        
        foreach ($required_fields as $field) {
            if (empty($auth_data[$field])) {
                $result['errors'][] = "Campo requerido faltante: {$field}";
            }
        }
        
        // Validar formato de username
        if (!empty($auth_data['username'])) {
            if (strlen($auth_data['username']) > 60) {
                $result['errors'][] = 'El nombre de usuario es demasiado largo';
            }
            
            if (!preg_match('/^[a-zA-Z0-9._@-]+$/', $auth_data['username'])) {
                $result['errors'][] = 'El nombre de usuario contiene caracteres no válidos';
            }
        }
        
        // Validar URL del cliente
        if (!empty($auth_data['client_url'])) {
            if (!filter_var($auth_data['client_url'], FILTER_VALIDATE_URL)) {
                $result['errors'][] = 'URL del cliente inválida';
            }
        }
        
        // Validar timestamp
        if (!empty($auth_data['timestamp'])) {
            if (!is_numeric($auth_data['timestamp'])) {
                $result['errors'][] = 'Timestamp inválido';
            } else {
                if (!SSO_Helper::validate_timestamp($auth_data['timestamp'])) {
                    $result['errors'][] = 'Timestamp expirado o inválido';
                }
            }
        }
        
        // Validar longitudes de hash y salt
        if (!empty($auth_data['password_hash']) && strlen($auth_data['password_hash']) !== 128) {
            $result['errors'][] = 'Hash de contraseña con formato inválido';
        }
        
        if (!empty($auth_data['salt']) && (strlen($auth_data['salt']) < 16 || strlen($auth_data['salt']) > 64)) {
            $result['errors'][] = 'Salt con longitud inválida';
        }
        
        $result['valid'] = empty($result['errors']);
        return $result;
    }
    
    /**
     * Validar datos de usuario para sincronización
     * 
     * @param array $user_data Datos del usuario
     * @return array Resultado de validación
     */
    public static function validate_user_sync_data($user_data) {
        $result = array('valid' => true, 'errors' => array(), 'warnings' => array());
        
        // Campos requeridos
        $required_fields = array('email', 'login', 'display_name');
        
        foreach ($required_fields as $field) {
            if (empty($user_data[$field])) {
                $result['errors'][] = "Campo requerido faltante: {$field}";
            }
        }
        
        // Validar email
        if (!empty($user_data['email']) && !is_email($user_data['email'])) {
            $result['errors'][] = 'Formato de email inválido';
        }
        
        // Validar login
        if (!empty($user_data['login'])) {
            if (strlen($user_data['login']) > 60) {
                $result['errors'][] = 'El nombre de usuario es demasiado largo';
            }
            
            if (!validate_username($user_data['login'])) {
                $result['errors'][] = 'El nombre de usuario contiene caracteres no válidos';
            }
        }
        
        // Validar rol
        if (!empty($user_data['role'])) {
            if (!get_role($user_data['role'])) {
                $result['warnings'][] = "El rol '{$user_data['role']}' no existe en este sitio";
            }
        }
        
        // Validar datos del plan SSO
        if (isset($user_data['sso_plan']) && is_array($user_data['sso_plan'])) {
            $plan_validation = self::validate_plan_data($user_data['sso_plan']);
            if (!$plan_validation['valid']) {
                $result['errors'] = array_merge($result['errors'], $plan_validation['errors']);
            }
            $result['warnings'] = array_merge($result['warnings'], $plan_validation['warnings']);
        }
        
        $result['valid'] = empty($result['errors']);
        return $result;
    }
    
    /**
     * Validar datos de plan de suscripción
     * 
     * @param array $plan_data Datos del plan
     * @return array Resultado de validación
     */
    public static function validate_plan_data($plan_data) {
        $result = array('valid' => true, 'errors' => array(), 'warnings' => array());
        
        // Validar ID del plan
        if (empty($plan_data['id'])) {
            $result['errors'][] = 'ID del plan es requerido';
        }
        
        // Validar nombre del plan
        if (empty($plan_data['name'])) {
            $result['errors'][] = 'Nombre del plan es requerido';
        }
        
        // Validar estado
        $valid_statuses = array('active', 'expired', 'cancelled', 'pending', 'none');
        if (!empty($plan_data['status']) && !in_array($plan_data['status'], $valid_statuses)) {
            $result['errors'][] = 'Estado del plan inválido';
        }
        
        // Validar roles
        if (isset($plan_data['roles']) && is_array($plan_data['roles'])) {
            foreach ($plan_data['roles'] as $role) {
                if (!get_role($role)) {
                    $result['warnings'][] = "El rol '{$role}' no existe en este sitio";
                }
            }
        }
        
        // Validar fechas
        if (!empty($plan_data['expiration_date'])) {
            if (strtotime($plan_data['expiration_date']) === false) {
                $result['errors'][] = 'Fecha de expiración inválida';
            }
        }
        
        if (!empty($plan_data['start_date'])) {
            if (strtotime($plan_data['start_date']) === false) {
                $result['errors'][] = 'Fecha de inicio inválida';
            }
        }
        
        $result['valid'] = empty($result['errors']);
        return $result;
    }
    
    /**
     * Sanitizar configuraciones del plugin
     * 
     * @param array $input Datos de entrada
     * @return array Datos sanitizados
     */
    public static function sanitize_plugin_settings($input) {
        $sanitized = array();
        
        // Sanitizar rol
        $sanitized['sso_role'] = isset($input['sso_role']) ? sanitize_key($input['sso_role']) : '';
        
        // Sanitizar clave secreta (se maneja en la clase de configuraciones)
        $sanitized['sso_secret_key'] = isset($input['sso_secret_key']) ? $input['sso_secret_key'] : '';
        
        // Sanitizar configuraciones del Host
        $sanitized['sso_allowed_clients'] = isset($input['sso_allowed_clients']) ? 
            sanitize_textarea_field($input['sso_allowed_clients']) : '';
        
        $sanitized['sso_allowed_roles'] = isset($input['sso_allowed_roles']) && is_array($input['sso_allowed_roles']) ? 
            array_map('sanitize_key', $input['sso_allowed_roles']) : array();
        
        // Sanitizar configuraciones del Cliente
        $sanitized['sso_host_url'] = isset($input['sso_host_url']) ? 
            esc_url_raw(trim($input['sso_host_url'])) : '';
        
        // Sanitizar configuraciones booleanas
        $boolean_fields = array(
            'sso_preserve_admin_roles', 'sso_enable_logging', 'sso_slo_enabled'
        );
        
        foreach ($boolean_fields as $field) {
            $sanitized[$field] = isset($input[$field]) ? (bool) $input[$field] : false;
        }
        
        // Sanitizar configuraciones numéricas
        $sanitized['sso_log_retention_days'] = isset($input['sso_log_retention_days']) ? 
            max(1, min(365, absint($input['sso_log_retention_days']))) : 30;
        
        // Sanitizar configuraciones de texto
        $text_fields = array('sso_plan_sync_mode', 'sso_default_plan_behavior');
        foreach ($text_fields as $field) {
            $sanitized[$field] = isset($input[$field]) ? sanitize_key($input[$field]) : '';
        }
        
        return $sanitized;
    }
    
    /**
     * Validar entorno del sistema
     * 
     * @return array Resultado de validación del entorno
     */
    public static function validate_system_environment() {
        $result = array('valid' => true, 'errors' => array(), 'warnings' => array());
        
        // Verificar versión de WordPress
        if (version_compare(get_bloginfo('version'), '5.0', '<')) {
            $result['errors'][] = 'Se requiere WordPress 5.0 o superior';
        }
        
        // Verificar versión de PHP
        if (version_compare(PHP_VERSION, '7.4', '<')) {
            $result['errors'][] = 'Se requiere PHP 7.4 o superior';
        }
        
        // Verificar extensiones de PHP
        $required_extensions = array('openssl', 'json', 'curl');
        foreach ($required_extensions as $extension) {
            if (!extension_loaded($extension)) {
                $result['errors'][] = "Extensión de PHP requerida: {$extension}";
            }
        }
        
        // Verificar constantes de WordPress
        if (!defined('AUTH_KEY') || !defined('AUTH_SALT')) {
            $result['errors'][] = 'Las constantes AUTH_KEY y AUTH_SALT deben estar definidas en wp-config.php';
        }
        
        // Verificar HTTPS en producción
        if (!is_ssl() && !defined('WP_DEBUG')) {
            $result['warnings'][] = 'Se recomienda usar HTTPS en producción';
        }
        
        // Verificar permisos de escritura
        if (!is_writable(WP_CONTENT_DIR)) {
            $result['warnings'][] = 'El directorio wp-content no tiene permisos de escritura';
        }
        
        $result['valid'] = empty($result['errors']);
        return $result;
    }
}