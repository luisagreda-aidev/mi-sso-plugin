<?php

/**
 * Clase de seguridad mejorada para el sistema SSO
 * Implementa medidas de seguridad adicionales y mejores prácticas
 */
class SSO_Security_Enhanced extends SSO_Security {

    private static $instance = null;
    private $security_headers_set = false;
    private $csrf_tokens = array();

    /**
     * Singleton pattern
     */
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    /**
     * Inicializar medidas de seguridad mejoradas
     */
    public function init_enhanced_security_measures() {
        // Llamar al método padre
        parent::init_security_measures();
        
        // Medidas adicionales
        $this->setup_content_security_policy();
        $this->setup_request_validation();
        $this->setup_ip_whitelist_validation();
        $this->monitor_suspicious_activity();
        
        // Hooks de seguridad
        add_action('wp_loaded', array($this, 'validate_request_integrity'));
        add_action('rest_api_init', array($this, 'setup_api_security'));
        add_filter('wp_headers', array($this, 'add_security_headers'));
    }

    /**
     * Configurar Content Security Policy
     */
    private function setup_content_security_policy() {
        if (!headers_sent() && strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/') !== false) {
            $csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; media-src 'self'; frame-src 'none';";
            header("Content-Security-Policy: " . $csp);
        }
    }

    /**
     * Configurar validación de requests
     */
    private function setup_request_validation() {
        // Validar tamaño de request
        $max_input_size = 1024 * 1024; // 1MB
        if (isset($_SERVER['CONTENT_LENGTH']) && $_SERVER['CONTENT_LENGTH'] > $max_input_size) {
            SSO_Logger::log("Request demasiado grande rechazado: " . $_SERVER['CONTENT_LENGTH'] . " bytes");
            wp_die('Request demasiado grande', 'Error de Seguridad', array('response' => 413));
        }
    }

    /**
     * Configurar validación de whitelist de IPs
     */
    private function setup_ip_whitelist_validation() {
        // Solo para endpoints críticos
        if (strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/v1/auth') !== false) {
            $this->validate_ip_whitelist();
        }
    }

    /**
     * Validar IP contra whitelist (si está configurada)
     */
    private function validate_ip_whitelist() {
        $settings = get_option('sso_plugin_settings');
        $ip_whitelist = isset($settings['sso_ip_whitelist']) ? $settings['sso_ip_whitelist'] : '';
        
        if (empty($ip_whitelist)) {
            return; // No hay whitelist configurada
        }
        
        $allowed_ips = array_filter(array_map('trim', explode("\n", $ip_whitelist)));
        $client_ip = SSO_Helper::get_client_ip();
        
        $ip_allowed = false;
        foreach ($allowed_ips as $allowed_ip) {
            if ($this->ip_in_range($client_ip, $allowed_ip)) {
                $ip_allowed = true;
                break;
            }
        }
        
        if (!$ip_allowed) {
            SSO_Logger::log("IP no autorizada bloqueada: {$client_ip}");
            wp_die('IP no autorizada', 'Error de Seguridad', array('response' => 403));
        }
    }

    /**
     * Verificar si una IP está en un rango permitido
     */
    private function ip_in_range($ip, $range) {
        if (strpos($range, '/') === false) {
            // IP individual
            return $ip === $range;
        }
        
        // Rango CIDR
        list($subnet, $mask) = explode('/', $range);
        
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || 
            !filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return false;
        }
        
        $ip_long = ip2long($ip);
        $subnet_long = ip2long($subnet);
        $mask_long = -1 << (32 - (int)$mask);
        
        return ($ip_long & $mask_long) === ($subnet_long & $mask_long);
    }

    /**
     * Monitorear actividad sospechosa
     */
    private function monitor_suspicious_activity() {
        // Detectar patrones de ataque comunes
        $this->detect_sql_injection_attempts();
        $this->detect_xss_attempts();
        $this->detect_path_traversal_attempts();
    }

    /**
     * Detectar intentos de inyección SQL
     */
    private function detect_sql_injection_attempts() {
        $suspicious_patterns = array(
            '/union\s+select/i',
            '/drop\s+table/i',
            '/insert\s+into/i',
            '/delete\s+from/i',
            '/update\s+set/i',
            '/exec\s*\(/i',
            '/script\s*:/i'
        );
        
        $request_data = array_merge($_GET, $_POST);
        foreach ($request_data as $key => $value) {
            if (is_string($value)) {
                foreach ($suspicious_patterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        SSO_Logger::log("Intento de inyección SQL detectado en {$key}: " . substr($value, 0, 100));
                        $this->block_suspicious_request('SQL Injection');
                        return;
                    }
                }
            }
        }
    }

    /**
     * Detectar intentos de XSS
     */
    private function detect_xss_attempts() {
        $suspicious_patterns = array(
            '/<script[^>]*>/i',
            '/javascript:/i',
            '/on\w+\s*=/i',
            '/<iframe[^>]*>/i',
            '/<object[^>]*>/i',
            '/<embed[^>]*>/i'
        );
        
        $request_data = array_merge($_GET, $_POST);
        foreach ($request_data as $key => $value) {
            if (is_string($value)) {
                foreach ($suspicious_patterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        SSO_Logger::log("Intento de XSS detectado en {$key}: " . substr($value, 0, 100));
                        $this->block_suspicious_request('XSS');
                        return;
                    }
                }
            }
        }
    }

    /**
     * Detectar intentos de path traversal
     */
    private function detect_path_traversal_attempts() {
        $suspicious_patterns = array(
            '/\.\.\//i',
            '/\.\.\\\\/i',
            '/%2e%2e%2f/i',
            '/%2e%2e%5c/i',
            '/\.\.%2f/i',
            '/\.\.%5c/i'
        );
        
        $request_uri = $_SERVER['REQUEST_URI'] ?? '';
        foreach ($suspicious_patterns as $pattern) {
            if (preg_match($pattern, $request_uri)) {
                SSO_Logger::log("Intento de path traversal detectado: " . $request_uri);
                $this->block_suspicious_request('Path Traversal');
                return;
            }
        }
    }

    /**
     * Bloquear request sospechoso
     */
    private function block_suspicious_request($attack_type) {
        $client_ip = SSO_Helper::get_client_ip();
        
        // Registrar en rate limiter como intento malicioso
        SSO_Rate_Limiter::record_attempt($client_ip, 'malicious_attempts');
        
        // Log detallado
        SSO_Logger::log("ATAQUE BLOQUEADO - Tipo: {$attack_type}, IP: {$client_ip}, URI: " . $_SERVER['REQUEST_URI']);
        
        // Respuesta de seguridad
        http_response_code(403);
        header('Content-Type: application/json');
        echo json_encode(array(
            'error' => 'Request bloqueado por seguridad',
            'code' => 'security_violation'
        ));
        exit;
    }

    /**
     * Validar integridad del request
     */
    public function validate_request_integrity() {
        // Solo para endpoints SSO
        if (strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/') === false) {
            return;
        }
        
        // Verificar rate limiting
        $client_ip = SSO_Helper::get_client_ip();
        if (!SSO_Rate_Limiter::check_ip_rate_limit('api_requests')) {
            $this->block_suspicious_request('Rate Limit Exceeded');
        }
        
        // Verificar User-Agent
        $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';
        if (empty($user_agent) || $this->is_suspicious_user_agent($user_agent)) {
            SSO_Logger::log("User-Agent sospechoso: " . $user_agent);
            $this->block_suspicious_request('Suspicious User Agent');
        }
    }

    /**
     * Verificar si el User-Agent es sospechoso
     */
    private function is_suspicious_user_agent($user_agent) {
        $suspicious_agents = array(
            'sqlmap',
            'nikto',
            'nmap',
            'masscan',
            'curl/7.0',
            'python-requests',
            'bot',
            'crawler',
            'spider'
        );
        
        $user_agent_lower = strtolower($user_agent);
        foreach ($suspicious_agents as $suspicious) {
            if (strpos($user_agent_lower, $suspicious) !== false) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * Configurar seguridad de API
     */
    public function setup_api_security() {
        // Middleware de seguridad para todas las rutas SSO
        add_filter('rest_pre_dispatch', array($this, 'api_security_middleware'), 10, 3);
    }

    /**
     * Middleware de seguridad para API
     */
    public function api_security_middleware($result, $server, $request) {
        $route = $request->get_route();
        
        // Solo aplicar a rutas SSO
        if (strpos($route, '/sso/') === false) {
            return $result;
        }
        
        // Verificar CSRF token para requests POST/PUT/DELETE
        $method = $request->get_method();
        if (in_array($method, array('POST', 'PUT', 'DELETE'))) {
            if (!$this->verify_csrf_token($request)) {
                return new WP_Error('csrf_invalid', 'Token CSRF inválido', array('status' => 403));
            }
        }
        
        // Verificar timestamp para prevenir replay attacks
        $timestamp = $request->get_param('timestamp');
        if ($timestamp && !SSO_Helper::validate_timestamp($timestamp, 300)) { // 5 minutos
            return new WP_Error('timestamp_invalid', 'Timestamp inválido o expirado', array('status' => 401));
        }
        
        return $result;
    }

    /**
     * Verificar token CSRF
     */
    private function verify_csrf_token($request) {
        $token = $request->get_header('X-CSRF-Token');
        if (empty($token)) {
            return false;
        }
        
        // Verificar que el token existe y no ha expirado
        $stored_token = get_transient('sso_csrf_' . $token);
        if ($stored_token === false) {
            return false;
        }
        
        // Eliminar token usado (one-time use)
        delete_transient('sso_csrf_' . $token);
        
        return true;
    }

    /**
     * Generar token CSRF
     */
    public function generate_csrf_token() {
        $token = wp_generate_password(32, false);
        set_transient('sso_csrf_' . $token, true, 300); // 5 minutos
        return $token;
    }

    /**
     * Añadir headers de seguridad
     */
    public function add_security_headers($headers) {
        if (strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/') !== false) {
            $headers['X-Content-Type-Options'] = 'nosniff';
            $headers['X-Frame-Options'] = 'DENY';
            $headers['X-XSS-Protection'] = '1; mode=block';
            $headers['Referrer-Policy'] = 'strict-origin-when-cross-origin';
            $headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()';
            $headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
        }
        
        return $headers;
    }

    /**
     * Cifrado mejorado con rotación de claves
     */
    public function encrypt_with_rotation($data) {
        $key_version = get_option('sso_key_version', 1);
        $encrypted = parent::encrypt_data($data);
        
        if ($encrypted !== false) {
            // Añadir versión de clave al inicio
            $encrypted = $key_version . ':' . $encrypted;
        }
        
        return $encrypted;
    }

    /**
     * Descifrado con soporte para múltiples versiones de clave
     */
    public function decrypt_with_rotation($data) {
        if (strpos($data, ':') !== false) {
            list($version, $encrypted_data) = explode(':', $data, 2);
            // Aquí se podría implementar lógica para claves antiguas
            return parent::decrypt_data($encrypted_data);
        }
        
        // Formato antiguo sin versión
        return parent::decrypt_data($data);
    }

    /**
     * Validación de entrada mejorada
     */
    public function validate_and_sanitize_input($input, $type = 'string') {
        switch ($type) {
            case 'email':
                return is_email($input) ? sanitize_email($input) : false;
                
            case 'url':
                return filter_var($input, FILTER_VALIDATE_URL) ? esc_url_raw($input) : false;
                
            case 'int':
                return filter_var($input, FILTER_VALIDATE_INT) !== false ? intval($input) : false;
                
            case 'username':
                return validate_username($input) ? sanitize_user($input) : false;
                
            case 'key':
                return preg_match('/^[a-zA-Z0-9_-]+$/', $input) ? sanitize_key($input) : false;
                
            case 'string':
            default:
                return sanitize_text_field($input);
        }
    }

    /**
     * Generar hash seguro para contraseñas con salt único
     */
    public function hash_password_secure($password, $cost = 12) {
        if (function_exists('password_hash')) {
            return password_hash($password, PASSWORD_ARGON2ID, array('cost' => $cost));
        }
        
        // Fallback para versiones antiguas de PHP
        return password_hash($password, PASSWORD_BCRYPT, array('cost' => $cost));
    }

    /**
     * Verificar hash de contraseña
     */
    public function verify_password_secure($password, $hash) {
        return password_verify($password, $hash);
    }

    /**
     * Limpiar datos sensibles de logs
     */
    public function sanitize_log_data($data) {
        $sensitive_keys = array('password', 'secret', 'key', 'token', 'auth');
        
        if (is_array($data)) {
            foreach ($data as $key => $value) {
                foreach ($sensitive_keys as $sensitive) {
                    if (stripos($key, $sensitive) !== false) {
                        $data[$key] = '[REDACTED]';
                        break;
                    }
                }
                
                if (is_array($value)) {
                    $data[$key] = $this->sanitize_log_data($value);
                }
            }
        }
        
        return $data;
    }

    /**
     * Obtener métricas de seguridad
     */
    public function get_security_metrics() {
        global $wpdb;
        
        $metrics = array(
            'blocked_requests_today' => 0,
            'failed_auth_attempts_today' => 0,
            'suspicious_ips' => array(),
            'security_events' => array()
        );
        
        // Obtener eventos de las últimas 24 horas
        $yesterday = date('Y-m-d H:i:s', strtotime('-24 hours'));
        
        $error_logs_table = $wpdb->prefix . 'sso_error_logs';
        $security_events = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$error_logs_table} WHERE timestamp > %s AND level IN ('CRITICAL', 'ERROR') ORDER BY timestamp DESC LIMIT 100",
            $yesterday
        ));
        
        $metrics['security_events'] = $security_events;
        $metrics['blocked_requests_today'] = count($security_events);
        
        return $metrics;
    }
}