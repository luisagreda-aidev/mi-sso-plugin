<?php

/**
 * Clase para implementar rate limiting en el sistema SSO
 * Previene ataques de fuerza bruta y abuso del sistema
 */
class SSO_Rate_Limiter {
    
    private static $cache_group = 'sso_rate_limit';
    private static $default_limits = array(
        'auth_attempts' => array('max' => 5, 'window' => 300), // 5 intentos en 5 minutos
        'api_requests' => array('max' => 100, 'window' => 3600), // 100 requests por hora
        'plan_sync' => array('max' => 10, 'window' => 600), // 10 sincronizaciones en 10 minutos
    );
    
    /**
     * Verificar si una acción está dentro de los límites permitidos
     * 
     * @param string $identifier Identificador único (IP, user_id, etc.)
     * @param string $action Tipo de acción (auth_attempts, api_requests, etc.)
     * @param array $custom_limits Límites personalizados (opcional)
     * @return bool True si está dentro del límite, false si excede
     */
    public static function check_rate_limit($identifier, $action = 'auth_attempts', $custom_limits = null) {
        // Obtener límites para la acción
        $limits = $custom_limits ?: (self::$default_limits[$action] ?? self::$default_limits['auth_attempts']);
        $max_attempts = $limits['max'];
        $window = $limits['window'];
        
        $cache_key = self::get_cache_key($identifier, $action);
        $current_time = time();
        $window_start = $current_time - $window;
        
        // Obtener intentos actuales del cache
        $attempts = wp_cache_get($cache_key, self::$cache_group);
        if ($attempts === false) {
            $attempts = array();
        }
        
        // Limpiar intentos antiguos fuera de la ventana de tiempo
        $attempts = array_filter($attempts, function($timestamp) use ($window_start) {
            return $timestamp > $window_start;
        });
        
        // Verificar si se excede el límite
        if (count($attempts) >= $max_attempts) {
            // Actualizar cache con intentos limpios
            wp_cache_set($cache_key, $attempts, self::$cache_group, $window);
            
            // Log del rate limit excedido
            SSO_Logger::log("Rate limit excedido para {$identifier} en acción {$action}. Intentos: " . count($attempts));
            
            return false;
        }
        
        // Registrar nuevo intento
        $attempts[] = $current_time;
        wp_cache_set($cache_key, $attempts, self::$cache_group, $window);
        
        return true;
    }
    
    /**
     * Registrar un intento sin verificar límites (para casos especiales)
     * 
     * @param string $identifier Identificador único
     * @param string $action Tipo de acción
     */
    public static function record_attempt($identifier, $action = 'auth_attempts') {
        $limits = self::$default_limits[$action] ?? self::$default_limits['auth_attempts'];
        $window = $limits['window'];
        
        $cache_key = self::get_cache_key($identifier, $action);
        $current_time = time();
        
        $attempts = wp_cache_get($cache_key, self::$cache_group);
        if ($attempts === false) {
            $attempts = array();
        }
        
        $attempts[] = $current_time;
        wp_cache_set($cache_key, $attempts, self::$cache_group, $window);
    }
    
    /**
     * Limpiar intentos para un identificador específico
     * 
     * @param string $identifier Identificador único
     * @param string $action Tipo de acción (opcional, si no se especifica limpia todas)
     */
    public static function clear_attempts($identifier, $action = null) {
        if ($action) {
            $cache_key = self::get_cache_key($identifier, $action);
            wp_cache_delete($cache_key, self::$cache_group);
        } else {
            // Limpiar todas las acciones para este identificador
            foreach (array_keys(self::$default_limits) as $action_type) {
                $cache_key = self::get_cache_key($identifier, $action_type);
                wp_cache_delete($cache_key, self::$cache_group);
            }
        }
        
        SSO_Logger::log("Rate limit limpiado para {$identifier}" . ($action ? " en acción {$action}" : ""));
    }
    
    /**
     * Obtener información sobre el estado actual del rate limit
     * 
     * @param string $identifier Identificador único
     * @param string $action Tipo de acción
     * @return array Información del estado
     */
    public static function get_limit_status($identifier, $action = 'auth_attempts') {
        $limits = self::$default_limits[$action] ?? self::$default_limits['auth_attempts'];
        $max_attempts = $limits['max'];
        $window = $limits['window'];
        
        $cache_key = self::get_cache_key($identifier, $action);
        $current_time = time();
        $window_start = $current_time - $window;
        
        $attempts = wp_cache_get($cache_key, self::$cache_group);
        if ($attempts === false) {
            $attempts = array();
        }
        
        // Limpiar intentos antiguos
        $valid_attempts = array_filter($attempts, function($timestamp) use ($window_start) {
            return $timestamp > $window_start;
        });
        
        $remaining_attempts = max(0, $max_attempts - count($valid_attempts));
        $next_reset = empty($valid_attempts) ? 0 : min($valid_attempts) + $window;
        
        return array(
            'current_attempts' => count($valid_attempts),
            'max_attempts' => $max_attempts,
            'remaining_attempts' => $remaining_attempts,
            'window_seconds' => $window,
            'next_reset_timestamp' => $next_reset,
            'is_limited' => count($valid_attempts) >= $max_attempts
        );
    }
    
    /**
     * Configurar límites personalizados para una acción
     * 
     * @param string $action Tipo de acción
     * @param int $max_attempts Número máximo de intentos
     * @param int $window Ventana de tiempo en segundos
     */
    public static function set_custom_limit($action, $max_attempts, $window) {
        self::$default_limits[$action] = array(
            'max' => $max_attempts,
            'window' => $window
        );
    }
    
    /**
     * Obtener clave de cache para un identificador y acción
     * 
     * @param string $identifier Identificador único
     * @param string $action Tipo de acción
     * @return string Clave de cache
     */
    private static function get_cache_key($identifier, $action) {
        return 'rate_limit_' . md5($identifier . '_' . $action);
    }
    
    /**
     * Limpiar todos los datos de rate limiting (para mantenimiento)
     */
    public static function flush_all_limits() {
        wp_cache_flush_group(self::$cache_group);
        SSO_Logger::log("Todos los rate limits han sido limpiados");
    }
    
    /**
     * Obtener estadísticas generales de rate limiting
     * 
     * @return array Estadísticas
     */
    public static function get_statistics() {
        // Esta función requeriría almacenamiento persistente para estadísticas
        // Por ahora retorna información básica
        return array(
            'configured_actions' => array_keys(self::$default_limits),
            'default_limits' => self::$default_limits,
            'cache_group' => self::$cache_group
        );
    }
    
    /**
     * Verificar rate limit basado en IP del cliente
     * 
     * @param string $action Tipo de acción
     * @param array $custom_limits Límites personalizados (opcional)
     * @return bool True si está dentro del límite
     */
    public static function check_ip_rate_limit($action = 'auth_attempts', $custom_limits = null) {
        $client_ip = SSO_Helper::get_client_ip();
        return self::check_rate_limit($client_ip, $action, $custom_limits);
    }
    
    /**
     * Verificar rate limit basado en usuario
     * 
     * @param int $user_id ID del usuario
     * @param string $action Tipo de acción
     * @param array $custom_limits Límites personalizados (opcional)
     * @return bool True si está dentro del límite
     */
    public static function check_user_rate_limit($user_id, $action = 'auth_attempts', $custom_limits = null) {
        return self::check_rate_limit('user_' . $user_id, $action, $custom_limits);
    }
    
    /**
     * Implementar backoff exponencial para intentos repetidos
     * 
     * @param string $identifier Identificador único
     * @param string $action Tipo de acción
     * @return int Tiempo de espera en segundos antes del próximo intento
     */
    public static function get_backoff_time($identifier, $action = 'auth_attempts') {
        $status = self::get_limit_status($identifier, $action);
        
        if (!$status['is_limited']) {
            return 0;
        }
        
        // Backoff exponencial: 2^(intentos - max_permitidos) * 60 segundos
        $excess_attempts = $status['current_attempts'] - $status['max_attempts'];
        $backoff_seconds = pow(2, min($excess_attempts, 10)) * 60; // Máximo ~17 horas
        
        return min($backoff_seconds, 86400); // Máximo 24 horas
    }
}
