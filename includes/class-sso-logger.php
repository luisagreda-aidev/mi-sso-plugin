<?php

class SSO_Logger {

    private static $log_levels = array(
        'DEBUG' => 0,
        'INFO' => 1,
        'WARNING' => 2,
        'ERROR' => 3,
        'CRITICAL' => 4
    );

    /**
     * Registrar mensaje con nivel específico
     *
     * @param string $message El mensaje a registrar
     * @param string $level Nivel del log (DEBUG, INFO, WARNING, ERROR, CRITICAL)
     * @param array $context Contexto adicional
     */
    public static function log($message, $level = 'INFO', $context = array()) {
        $settings = get_option('sso_plugin_settings', array());
        $logging_enabled = isset($settings['sso_enable_logging']) ? $settings['sso_enable_logging'] : true;
        
        if (!$logging_enabled) {
            return;
        }

        // Formatear mensaje con timestamp y nivel
        $timestamp = current_time('Y-m-d H:i:s');
        $formatted_message = "[{$timestamp}] [{$level}] [Mi SSO Plugin] {$message}";
        
        // Añadir contexto si existe
        if (!empty($context)) {
            $formatted_message .= ' | Context: ' . json_encode($context);
        }

        // Log a archivo de WordPress si está habilitado
        if (defined('WP_DEBUG') && WP_DEBUG === true && defined('WP_DEBUG_LOG') && WP_DEBUG_LOG === true) {
            error_log($formatted_message);
        }

        // Log a base de datos para logs críticos y errores
        if (in_array($level, array('ERROR', 'CRITICAL'))) {
            self::log_to_database($message, $level, $context);
        }

        // Enviar notificación para logs críticos
        if ($level === 'CRITICAL') {
            self::send_critical_notification($message, $context);
        }
    }

    /**
     * Log de debug
     */
    public static function debug($message, $context = array()) {
        self::log($message, 'DEBUG', $context);
    }

    /**
     * Log de información
     */
    public static function info($message, $context = array()) {
        self::log($message, 'INFO', $context);
    }

    /**
     * Log de advertencia
     */
    public static function warning($message, $context = array()) {
        self::log($message, 'WARNING', $context);
    }

    /**
     * Log de error
     */
    public static function error($message, $context = array()) {
        self::log($message, 'ERROR', $context);
    }

    /**
     * Log crítico
     */
    public static function critical($message, $context = array()) {
        self::log($message, 'CRITICAL', $context);
    }

    /**
     * Registrar en base de datos
     */
    private static function log_to_database($message, $level, $context) {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_error_logs';
        
        // Crear tabla si no existe
        self::ensure_error_log_table_exists();
        
        $log_data = array(
            'timestamp' => current_time('mysql'),
            'level' => $level,
            'message' => $message,
            'context' => json_encode($context),
            'ip_address' => SSO_Helper::get_client_ip(),
            'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field($_SERVER['HTTP_USER_AGENT']) : '',
            'request_uri' => isset($_SERVER['REQUEST_URI']) ? sanitize_text_field($_SERVER['REQUEST_URI']) : ''
        );

        $wpdb->insert(
            $table_name,
            $log_data,
            array('%s', '%s', '%s', '%s', '%s', '%s', '%s')
        );
    }

    /**
     * Asegurar que la tabla de logs de error existe
     */
    private static function ensure_error_log_table_exists() {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_error_logs';
        $charset_collate = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE IF NOT EXISTS $table_name (
            id mediumint(9) NOT NULL AUTO_INCREMENT,
            timestamp datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
            level varchar(20) NOT NULL,
            message text NOT NULL,
            context text DEFAULT '' NOT NULL,
            ip_address varchar(100) NOT NULL,
            user_agent text DEFAULT '' NOT NULL,
            request_uri varchar(255) DEFAULT '' NOT NULL,
            PRIMARY KEY (id),
            KEY timestamp (timestamp),
            KEY level (level)
        ) $charset_collate;";

        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
        dbDelta($sql);
    }

    /**
     * Enviar notificación crítica
     */
    private static function send_critical_notification($message, $context) {
        // Solo enviar una notificación por hora para evitar spam
        $notification_key = 'sso_critical_notification_' . md5($message);
        $last_sent = get_transient($notification_key);
        
        if ($last_sent) {
            return; // Ya se envió una notificación reciente
        }

        $admin_email = get_option('admin_email');
        $site_name = get_bloginfo('name');
        $site_url = home_url();
        
        $subject = "[CRÍTICO] Mi SSO Plugin - {$site_name}";
        $body = "Se ha detectado un error crítico en el plugin Mi SSO Plugin Enhanced:\n\n";
        $body .= "Mensaje: {$message}\n";
        $body .= "Sitio: {$site_url}\n";
        $body .= "Timestamp: " . current_time('Y-m-d H:i:s') . "\n";
        
        if (!empty($context)) {
            $body .= "Contexto: " . print_r($context, true) . "\n";
        }
        
        $body .= "\nPor favor, revise los logs del sistema para más detalles.";

        wp_mail($admin_email, $subject, $body);
        
        // Marcar como enviado por 1 hora
        set_transient($notification_key, time(), HOUR_IN_SECONDS);
    }

    /**
     * Obtener logs recientes de la base de datos
     */
    public static function get_recent_logs($limit = 50, $level = null) {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_error_logs';
        
        $where_clause = '';
        if ($level) {
            $where_clause = $wpdb->prepare(' WHERE level = %s', $level);
        }
        
        $query = "SELECT * FROM {$table_name}{$where_clause} ORDER BY timestamp DESC LIMIT %d";
        
        return $wpdb->get_results($wpdb->prepare($query, $limit));
    }

    /**
     * Limpiar logs antiguos
     */
    public static function cleanup_old_logs($days = 30) {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_error_logs';
        $cutoff_date = date('Y-m-d H:i:s', strtotime("-{$days} days"));
        
        $deleted = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$table_name} WHERE timestamp < %s",
            $cutoff_date
        ));
        
        if ($deleted > 0) {
            self::info("Limpieza de logs completada: {$deleted} registros eliminados");
        }
        
        return $deleted;
    }

    /**
     * Obtener estadísticas de logs
     */
    public static function get_log_statistics() {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_error_logs';
        
        $stats = array();
        
        // Total de logs por nivel en las últimas 24 horas
        foreach (self::$log_levels as $level => $priority) {
            $count = $wpdb->get_var($wpdb->prepare(
                "SELECT COUNT(*) FROM {$table_name} WHERE level = %s AND timestamp >= %s",
                $level,
                date('Y-m-d H:i:s', strtotime('-24 hours'))
            ));
            $stats['last_24h'][$level] = intval($count);
        }
        
        // Total general
        $stats['total'] = $wpdb->get_var("SELECT COUNT(*) FROM {$table_name}");
        
        // Último log crítico
        $last_critical = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table_name} WHERE level = %s ORDER BY timestamp DESC LIMIT 1",
            'CRITICAL'
        ));
        $stats['last_critical'] = $last_critical;
        
        return $stats;
    }

    /**
     * Verificar salud del sistema de logging
     */
    public static function check_logging_health() {
        $issues = array();
        
        // Verificar si el logging está habilitado
        $settings = get_option('sso_plugin_settings', array());
        $logging_enabled = isset($settings['sso_enable_logging']) ? $settings['sso_enable_logging'] : true;
        
        if (!$logging_enabled) {
            $issues[] = 'El logging está deshabilitado en la configuración';
        }
        
        // Verificar WP_DEBUG_LOG
        if (!defined('WP_DEBUG_LOG') || !WP_DEBUG_LOG) {
            $issues[] = 'WP_DEBUG_LOG no está habilitado';
        }
        
        // Verificar permisos de escritura
        $upload_dir = wp_upload_dir();
        if (!is_writable($upload_dir['basedir'])) {
            $issues[] = 'No hay permisos de escritura en el directorio de uploads';
        }
        
        // Verificar tabla de logs
        global $wpdb;
        $table_name = $wpdb->prefix . 'sso_error_logs';
        $table_exists = $wpdb->get_var("SHOW TABLES LIKE '{$table_name}'") === $table_name;
        
        if (!$table_exists) {
            $issues[] = 'La tabla de logs de error no existe';
        }
        
        return array(
            'healthy' => empty($issues),
            'issues' => $issues
        );
    }
}