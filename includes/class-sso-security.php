<?php

class SSO_Security {

    private $secret_key;

    public function __construct() {
        // No generar clave automáticamente - debe ser configurada manualmente
        $this->secret_key = '';
    }

    /**
     * Obtener clave secreta desde configuración del plugin
     */
    public function get_secret_key() {
        $settings = get_option('sso_plugin_settings', array());
        $encrypted_key = isset($settings['sso_secret_key']) ? $settings['sso_secret_key'] : '';
        
        if (empty($encrypted_key)) {
            return '';
        }
        
        return SSO_Helper::sso_decrypt($encrypted_key);
    }

    /**
     * Cifrar datos usando AES-256-CBC
     */
    public function encrypt_data($data) {
        $secret_key = $this->get_secret_key();
        if (empty($secret_key)) {
            SSO_Logger::log('CRÍTICO: Intento de cifrado sin clave secreta configurada');
            return false;
        }
        
        if (!extension_loaded('openssl')) {
            SSO_Logger::log('CRÍTICO: Extensión OpenSSL no disponible para cifrado');
            return false;
        }
        
        $key = hash('sha256', $secret_key);
        $iv = openssl_random_pseudo_bytes(16);
        
        if ($iv === false) {
            SSO_Logger::log('ERROR: No se pudo generar IV para cifrado');
            return false;
        }
        
        $encrypted = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
        
        if ($encrypted === false) {
            SSO_Logger::log('ERROR: Fallo en el cifrado de datos');
            return false;
        }
        
        return base64_encode($iv . $encrypted);
    }

    /**
     * Descifrar datos usando AES-256-CBC
     */
    public function decrypt_data($data) {
        $secret_key = $this->get_secret_key();
        if (empty($secret_key)) {
            SSO_Logger::log('CRÍTICO: Intento de descifrado sin clave secreta configurada');
            return false;
        }
        
        if (!extension_loaded('openssl')) {
            SSO_Logger::log('CRÍTICO: Extensión OpenSSL no disponible para descifrado');
            return false;
        }
        
        $data_decoded = base64_decode($data);
        if ($data_decoded === false || strlen($data_decoded) < 16) {
            SSO_Logger::log('ERROR: Datos cifrados inválidos o corruptos');
            return false;
        }
        
        $iv = substr($data_decoded, 0, 16);
        $encrypted = substr($data_decoded, 16);
        
        $key = hash('sha256', $secret_key);
        $decrypted = openssl_decrypt($encrypted, 'aes-256-cbc', $key, 0, $iv);
        
        if ($decrypted === false) {
            SSO_Logger::log('ERROR: Fallo en el descifrado de datos');
            return false;
        }
        
        return $decrypted;
    }

    /**
     * Verificar firma HMAC con protección contra timing attacks
     */
    public function verify_signature($data, $signature) {
        $secret_key = $this->get_secret_key();
        if (empty($secret_key)) {
            // Realizar operación dummy para mantener tiempo constante
            hash_hmac('sha256', 'dummy_data', 'dummy_key');
            return false;
        }
        
        if (empty($signature)) {
            // Realizar operación dummy para mantener tiempo constante
            hash_hmac('sha256', $data, $secret_key);
            return false;
        }
        
        $expected_signature = hash_hmac('sha256', $data, $secret_key);
        
        // Usar hash_equals para prevenir timing attacks
        return hash_equals($expected_signature, $signature);
    }

    /**
     * Generar firma HMAC
     */
    public function generate_signature($data) {
        $secret_key = $this->get_secret_key();
        if (empty($secret_key)) {
            return false;
        }
        
        return hash_hmac('sha256', $data, $secret_key);
    }

    /**
     * Inicializar medidas de seguridad
     */
    public function init_security_measures() {
        // Verificar configuración de seguridad
        $this->check_security_configuration();
        
        // Configurar headers de seguridad
        $this->set_security_headers();
        
        // Verificar HTTPS en producción
        $this->enforce_https();
    }

    /**
     * Verificar configuración de seguridad
     */
    private function check_security_configuration() {
        $settings = get_option('sso_plugin_settings', array());
        
        // Verificar que hay clave secreta configurada
        if (empty($settings['sso_secret_key'])) {
            add_action('admin_notices', function() {
                echo '<div class="notice notice-error"><p><strong>Mi SSO Plugin Enhanced:</strong> CRÍTICO - No hay clave secreta configurada. El plugin no funcionará correctamente.</p></div>';
            });
        }
        
        // Verificar longitud de clave secreta
        $secret_key = $this->get_secret_key();
        if (!empty($secret_key) && strlen($secret_key) < 32) {
            add_action('admin_notices', function() {
                echo '<div class="notice notice-warning"><p><strong>Mi SSO Plugin Enhanced:</strong> La clave secreta es demasiado corta. Se recomienda al menos 32 caracteres.</p></div>';
            });
        }
    }

    /**
     * Configurar headers de seguridad
     */
    private function set_security_headers() {
        if (!headers_sent()) {
            // Solo para requests de API SSO
            if (strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/') !== false) {
                header('X-Content-Type-Options: nosniff');
                header('X-Frame-Options: DENY');
                header('X-XSS-Protection: 1; mode=block');
                header('Referrer-Policy: strict-origin-when-cross-origin');
            }
        }
    }

    /**
     * Forzar HTTPS en producción
     */
    private function enforce_https() {
        // Solo verificar en requests de API SSO
        if (strpos($_SERVER['REQUEST_URI'], '/wp-json/sso/') !== false) {
            if (!is_ssl() && !defined('WP_DEBUG') || !WP_DEBUG) {
                SSO_Logger::log('CRÍTICO: Intento de acceso SSO sin HTTPS en producción');
                wp_die('HTTPS requerido para SSO', 'Error de Seguridad', array('response' => 403));
            }
        }
    }

    /**
     * Generar clave secreta segura (para uso en interfaz de administración)
     */
    public static function generate_secure_key($length = 32) {
        if (function_exists('random_bytes')) {
            try {
                return bin2hex(random_bytes($length / 2));
            } catch (Exception $e) {
                SSO_Logger::log('ERROR: No se pudo generar clave con random_bytes: ' . $e->getMessage());
            }
        }
        
        // Fallback usando wp_generate_password con caracteres seguros
        $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+-=[]{}|;:,.<>?';
        $key = '';
        for ($i = 0; $i < $length; $i++) {
            $key .= $chars[wp_rand(0, strlen($chars) - 1)];
        }
        return $key;
    }
}


