<?php

class SSO_Helper {

    /**
     * Normaliza una URL para comparación, eliminando el esquema, 'www.' y la barra final.
     *
     * @param string $url La URL a normalizar.
     * @return string La URL normalizada.
     */
    public static function normalize_url($url) {
        $url = preg_replace('/^https?:\/\//', '', $url); // Eliminar http/https
        $url = preg_replace('/^www\./', '', $url);      // Eliminar www.
        return rtrim($url, '/');                        // Eliminar slash final
    }

    /**
     * Obtiene la IP del cliente de forma segura.
     * Intenta detectar la IP real detrás de un proxy, confiando en cabeceras comunes.
     * ADVERTENCIA: El servidor web debe estar configurado para sobreescribir o eliminar estas
     * cabeceras si vienen del cliente final para prevenir IP Spoofing.
     *
     * @return string La IP del cliente.
     */
    public static function get_client_ip() {
        /**
         * Por defecto, solo confiamos en REMOTE_ADDR, ya que es la única variable que no puede ser
         * falsificada fácilmente por el cliente. Las cabeceras como HTTP_X_FORWARDED_FOR son
         * fiables únicamente si el servidor está detrás de un proxy de confianza que las establece
         * correctamente.
         *
         * Para configuraciones avanzadas con proxies, se puede usar el filtro 'sso_client_ip_headers'
         * para añadir cabeceras de confianza en el orden de prioridad deseado.
         * Ejemplo en functions.php del tema:
         * add_filter('sso_client_ip_headers', function($headers) {
         *     // Confiar en un balanceador de carga que establece HTTP_X_FORWARDED_FOR
         *     return array('HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR');
         * });
         */
        $ip_headers = apply_filters('sso_client_ip_headers', array('REMOTE_ADDR'));

        foreach ($ip_headers as $header) {
            if (!empty($_SERVER[$header])) {
                // Tomar la primera IP de la lista si es una lista separada por comas (común en X-Forwarded-For)
                $ip_list = explode(',', $_SERVER[$header]);
                $ip = trim($ip_list[0]);

                // Validar que la IP sea una IP válida. No se restringen rangos privados/reservados
                // para permitir entornos de desarrollo y redes internas.
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return sanitize_text_field($ip);
                }
            }
        }

        return '0.0.0.0';
    }
    /**
     * Cifra un valor usando las sales de WordPress con IV aleatorio.
     * @param string $data El texto plano a cifrar.
     * @return string|false El texto cifrado o false en caso de error.
     */
    public static function sso_encrypt($data) {
        if (!defined('AUTH_KEY') || !defined('AUTH_SALT')) {
            // Es crucial que estas constantes estén definidas en wp-config.php
            return false;
        }
        
        if (!extension_loaded('openssl')) {
            SSO_Logger::log('CRÍTICO: Extensión OpenSSL no disponible para encriptación');
            return false;
        }
        
        $key = hash('sha256', AUTH_KEY . AUTH_SALT);
        $iv = openssl_random_pseudo_bytes(16); // IV aleatorio para cada operación
        
        if ($iv === false) {
            SSO_Logger::log('ERROR: No se pudo generar IV aleatorio');
            return false;
        }
        
        $encrypted = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
        
        if ($encrypted === false) {
            SSO_Logger::log('ERROR: Fallo en la encriptación de datos');
            return false;
        }
        
        // Incluir IV al inicio del resultado encriptado
        return base64_encode($iv . $encrypted);
    }

    /**
     * Descifra un valor usando las sales de WordPress.
     * @param string $data_b64 El texto cifrado en base64.
     * @return string|false El texto plano descifrado o false en caso de error.
     */
    public static function sso_decrypt($data_b64) {
        if (!defined('AUTH_KEY') || !defined('AUTH_SALT')) {
            return false;
        }
        
        if (!extension_loaded('openssl')) {
            SSO_Logger::log('CRÍTICO: Extensión OpenSSL no disponible para desencriptación');
            return false;
        }
        
        $data = base64_decode($data_b64);
        
        if ($data === false || strlen($data) < 16) {
            SSO_Logger::log('ERROR: Datos encriptados inválidos o corruptos');
            return false;
        }
        
        // Extraer IV del inicio de los datos
        $iv = substr($data, 0, 16);
        $encrypted = substr($data, 16);
        
        $key = hash('sha256', AUTH_KEY . AUTH_SALT);
        $decrypted = openssl_decrypt($encrypted, 'aes-256-cbc', $key, 0, $iv);
        
        if ($decrypted === false) {
            SSO_Logger::log('ERROR: Fallo en la desencriptación de datos');
            return false;
        }
        
        return $decrypted;
    }

    /**
     * Generar hash seguro de contraseña para transmisión
     * @param string $password Contraseña en texto plano
     * @param string $salt Salt único para el hash
     * @return string Hash de la contraseña
     */
    public static function hash_password_for_transmission($password, $salt) {
        if (empty($password) || empty($salt)) {
            return false;
        }
        
        // Usar PBKDF2 con SHA-256 para hash seguro
        return hash_pbkdf2('sha256', $password, $salt, 10000, 64);
    }

    /**
     * Generar salt aleatorio para hash de contraseñas
     * @param int $length Longitud del salt (por defecto 32)
     * @return string Salt aleatorio
     */
    public static function generate_salt($length = 32) {
        if (function_exists('random_bytes')) {
            try {
                return bin2hex(random_bytes($length / 2));
            } catch (Exception $e) {
                SSO_Logger::log('ERROR: No se pudo generar salt con random_bytes: ' . $e->getMessage());
            }
        }
        
        // Fallback usando wp_generate_password
        return wp_generate_password($length, false);
    }

    /**
     * Generar firma HMAC para validar integridad de datos
     * @param array $data Datos a firmar
     * @param string $secret_key Clave secreta
     * @return string Firma HMAC
     */
    public static function generate_hmac_signature($data, $secret_key) {
        if (empty($secret_key)) {
            return false;
        }
        
        // Convertir array a JSON para consistencia
        $data_string = is_array($data) ? json_encode($data, JSON_UNESCAPED_SLASHES) : $data;
        
        return hash_hmac('sha256', $data_string, $secret_key);
    }

    /**
     * Validar firma HMAC
     * @param array $data Datos originales
     * @param string $signature Firma a validar
     * @param string $secret_key Clave secreta
     * @return bool True si la firma es válida
     */
    public static function validate_hmac_signature($data, $signature, $secret_key) {
        if (empty($secret_key) || empty($signature)) {
            return false;
        }
        
        $expected_signature = self::generate_hmac_signature($data, $secret_key);
        
        if ($expected_signature === false) {
            return false;
        }
        
        // Usar hash_equals para prevenir timing attacks
        return hash_equals($expected_signature, $signature);
    }

    /**
     * Validar timestamp para prevenir replay attacks
     * @param int $timestamp Timestamp a validar
     * @param int $max_age Edad máxima permitida en segundos (por defecto 5 minutos)
     * @return bool True si el timestamp es válido
     */
    public static function validate_timestamp($timestamp, $max_age = 300) {
        $current_time = time();
        $age = $current_time - $timestamp;
        
        // Verificar que el timestamp no sea del futuro (con tolerancia de 30 segundos)
        if ($timestamp > $current_time + 30) {
            return false;
        }
        
        // Verificar que no sea demasiado antiguo
        return $age <= $max_age;
    }
}