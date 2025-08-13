<?php

/**
 * Optimizador de rendimiento para manejar alta concurrencia
 * Diseñado para soportar 10,000+ usuarios simultáneos
 */
class SSO_Performance_Optimizer {

    private static $instance = null;
    private $cache_enabled = false;
    private $object_cache_enabled = false;
    private $redis_enabled = false;
    
    /**
     * Singleton pattern
     */
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function __construct() {
        $this->init_cache_detection();
        $this->init_performance_hooks();
    }

    /**
     * Detectar sistemas de cache disponibles
     */
    private function init_cache_detection() {
        // Detectar object cache (Redis, Memcached)
        $this->object_cache_enabled = wp_using_ext_object_cache();
        
        // Detectar Redis específicamente
        $this->redis_enabled = class_exists('Redis') || class_exists('Predis\Client');
        
        // Cache general habilitado
        $this->cache_enabled = $this->object_cache_enabled || function_exists('wp_cache_get');
        
        SSO_Logger::log("Cache detection - Object Cache: " . ($this->object_cache_enabled ? 'Yes' : 'No') . 
                       ", Redis: " . ($this->redis_enabled ? 'Yes' : 'No'));
    }

    /**
     * Inicializar hooks de rendimiento
     */
    private function init_performance_hooks() {
        // Optimizar consultas de base de datos
        add_action('init', array($this, 'optimize_database_queries'));
        
        // Cache de resultados de autenticación
        add_filter('sso_auth_result', array($this, 'cache_auth_result'), 10, 3);
        
        // Optimizar rate limiting para alta concurrencia
        add_filter('sso_rate_limit_config', array($this, 'optimize_rate_limits'));
        
        // Batch processing para sincronización masiva
        add_action('sso_batch_sync_users', array($this, 'batch_sync_users'));
    }

    /**
     * Optimizar configuración de rate limiting para alta concurrencia
     */
    public function optimize_rate_limits($config) {
        // Configuración optimizada para 10,000 usuarios simultáneos
        return array(
            'auth_attempts' => array(
                'max' => 20,        // Más permisivo para usuarios legítimos
                'window' => 300,    // 5 minutos
                'burst' => 5        // Ráfaga inicial permitida
            ),
            'api_requests' => array(
                'max' => 1000,      // 1000 requests por hora por IP
                'window' => 3600,
                'burst' => 50
            ),
            'plan_sync' => array(
                'max' => 50,        // Más sincronizaciones por ventana
                'window' => 600,
                'burst' => 10
            ),
            'concurrent_auth' => array(
                'max' => 100,       // 100 autenticaciones simultáneas por IP
                'window' => 60,     // 1 minuto
                'burst' => 20
            )
        );
    }

    /**
     * Cache optimizado para resultados de autenticación
     */
    public function cache_auth_result($result, $user_email, $client_url) {
        if (!$this->cache_enabled || is_wp_error($result)) {
            return $result;
        }

        $cache_key = 'sso_auth_' . md5($user_email . $client_url);
        $cache_duration = 300; // 5 minutos

        // Guardar en cache solo datos no sensibles
        $cached_data = array(
            'user_id' => $result['user_id'] ?? null,
            'display_name' => $result['display_name'] ?? '',
            'roles' => $result['roles'] ?? array(),
            'plan_id' => $result['sso_plan']['id'] ?? '',
            'plan_status' => $result['sso_plan']['status'] ?? '',
            'timestamp' => time()
        );

        wp_cache_set($cache_key, $cached_data, 'sso_auth_cache', $cache_duration);
        
        return $result;
    }

    /**
     * Optimizar consultas de base de datos
     */
    public function optimize_database_queries() {
        global $wpdb;

        // Crear índices optimizados para alta concurrencia
        $this->create_performance_indexes();
        
        // Configurar timeouts optimizados
        $wpdb->query("SET SESSION wait_timeout = 300");
        $wpdb->query("SET SESSION interactive_timeout = 300");
        
        // Optimizar configuración de MySQL para SSO
        $this->optimize_mysql_config();
    }

    /**
     * Crear índices de base de datos optimizados
     */
    private function create_performance_indexes() {
        global $wpdb;

        $indexes = array(
            // Tabla de logs de autenticación
            array(
                'table' => $wpdb->prefix . 'sso_auth_logs',
                'indexes' => array(
                    'idx_user_timestamp' => 'user_id, timestamp',
                    'idx_client_timestamp' => 'client_url, timestamp',
                    'idx_ip_timestamp' => 'ip_address, timestamp',
                    'idx_plan_timestamp' => 'plan_id, timestamp'
                )
            ),
            // Tabla de sincronización de planes
            array(
                'table' => $wpdb->prefix . 'sso_plan_sync_log',
                'indexes' => array(
                    'idx_user_sync' => 'user_id, sync_timestamp',
                    'idx_client_sync' => 'client_url, sync_timestamp',
                    'idx_status_sync' => 'sync_status, sync_timestamp'
                )
            ),
            // Tabla de logs de error
            array(
                'table' => $wpdb->prefix . 'sso_error_logs',
                'indexes' => array(
                    'idx_level_timestamp' => 'level, timestamp',
                    'idx_ip_timestamp' => 'ip_address, timestamp'
                )
            )
        );

        foreach ($indexes as $table_config) {
            $table = $table_config['table'];
            
            // Verificar si la tabla existe
            if ($wpdb->get_var("SHOW TABLES LIKE '{$table}'") !== $table) {
                continue;
            }

            foreach ($table_config['indexes'] as $index_name => $columns) {
                // Verificar si el índice ya existe
                $existing_index = $wpdb->get_var(
                    "SHOW INDEX FROM {$table} WHERE Key_name = '{$index_name}'"
                );

                if (!$existing_index) {
                    $sql = "CREATE INDEX {$index_name} ON {$table} ({$columns})";
                    $wpdb->query($sql);
                    SSO_Logger::log("Índice creado: {$index_name} en {$table}");
                }
            }
        }
    }

    /**
     * Optimizar configuración de MySQL para SSO
     */
    private function optimize_mysql_config() {
        global $wpdb;

        // Configuraciones recomendadas para alta concurrencia
        $mysql_optimizations = array(
            'innodb_buffer_pool_size' => '1G',
            'innodb_log_file_size' => '256M',
            'innodb_flush_log_at_trx_commit' => '2',
            'innodb_thread_concurrency' => '0',
            'max_connections' => '1000',
            'thread_cache_size' => '100',
            'query_cache_size' => '128M',
            'query_cache_type' => 'ON'
        );

        // Log de recomendaciones (no aplicar automáticamente)
        SSO_Logger::log("Configuraciones MySQL recomendadas para alta concurrencia:", $mysql_optimizations);
    }

    /**
     * Procesamiento en lotes para sincronización masiva
     */
    public function batch_sync_users($user_ids, $batch_size = 100) {
        if (!is_array($user_ids) || empty($user_ids)) {
            return;
        }

        $batches = array_chunk($user_ids, $batch_size);
        $total_batches = count($batches);

        SSO_Logger::log("Iniciando sincronización en lotes: {$total_batches} lotes de {$batch_size} usuarios");

        foreach ($batches as $batch_index => $batch_users) {
            $this->process_user_batch($batch_users, $batch_index + 1, $total_batches);
            
            // Pausa entre lotes para evitar sobrecarga
            if ($batch_index < $total_batches - 1) {
                usleep(100000); // 100ms
            }
        }

        SSO_Logger::log("Sincronización en lotes completada");
    }

    /**
     * Procesar un lote de usuarios
     */
    private function process_user_batch($user_ids, $batch_number, $total_batches) {
        global $wpdb;

        // Preparar consulta optimizada para múltiples usuarios
        $placeholders = implode(',', array_fill(0, count($user_ids), '%d'));
        
        $users_data = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT ID, user_email, user_login, display_name 
                 FROM {$wpdb->users} 
                 WHERE ID IN ({$placeholders})",
                ...$user_ids
            )
        );

        foreach ($users_data as $user_data) {
            $this->sync_single_user($user_data);
        }

        SSO_Logger::log("Lote {$batch_number}/{$total_batches} procesado: " . count($users_data) . " usuarios");
    }

    /**
     * Sincronizar un usuario individual (optimizado)
     */
    private function sync_single_user($user_data) {
        // Implementar lógica de sincronización optimizada
        $pms_integration = new SSO_PMS_Integration();
        
        if ($pms_integration->is_pms_active()) {
            $plan_info = $pms_integration->get_user_active_plan($user_data->ID);
            
            if ($plan_info) {
                // Actualizar metadatos en una sola consulta
                $this->bulk_update_user_meta($user_data->ID, array(
                    '_sso_synced_plan_id' => $plan_info['id'],
                    '_sso_synced_plan_name' => $plan_info['name'],
                    '_sso_synced_plan_status' => $plan_info['status'],
                    '_sso_last_sync_timestamp' => current_time('mysql')
                ));
            }
        }
    }

    /**
     * Actualización masiva de metadatos de usuario
     */
    private function bulk_update_user_meta($user_id, $meta_data) {
        global $wpdb;

        $values = array();
        $placeholders = array();

        foreach ($meta_data as $meta_key => $meta_value) {
            $values[] = $user_id;
            $values[] = $meta_key;
            $values[] = maybe_serialize($meta_value);
            $placeholders[] = '(%d, %s, %s)';
        }

        if (!empty($values)) {
            $sql = "INSERT INTO {$wpdb->usermeta} (user_id, meta_key, meta_value) 
                    VALUES " . implode(', ', $placeholders) . "
                    ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)";

            $wpdb->query($wpdb->prepare($sql, ...$values));
        }
    }

    /**
     * Monitoreo de rendimiento en tiempo real
     */
    public function get_performance_metrics() {
        global $wpdb;

        $metrics = array(
            'timestamp' => current_time('mysql'),
            'memory_usage' => memory_get_usage(true),
            'memory_peak' => memory_get_peak_usage(true),
            'cache_enabled' => $this->cache_enabled,
            'object_cache' => $this->object_cache_enabled,
            'redis_enabled' => $this->redis_enabled
        );

        // Métricas de base de datos
        $db_metrics = $wpdb->get_row(
            "SHOW STATUS WHERE Variable_name IN ('Threads_connected', 'Queries', 'Slow_queries')",
            ARRAY_A
        );

        if ($db_metrics) {
            $metrics['db_connections'] = $db_metrics['Threads_connected'] ?? 0;
            $metrics['db_queries'] = $db_metrics['Queries'] ?? 0;
            $metrics['db_slow_queries'] = $db_metrics['Slow_queries'] ?? 0;
        }

        // Métricas de cache
        if ($this->object_cache_enabled) {
            $cache_stats = wp_cache_get_stats();
            $metrics['cache_hits'] = $cache_stats['hits'] ?? 0;
            $metrics['cache_misses'] = $cache_stats['misses'] ?? 0;
        }

        return $metrics;
    }

    /**
     * Configuración automática para alta concurrencia
     */
    public function auto_configure_for_high_load() {
        // Configurar límites de rate limiting optimizados
        SSO_Rate_Limiter::set_custom_limit('auth_attempts', 50, 300);
        SSO_Rate_Limiter::set_custom_limit('api_requests', 2000, 3600);
        SSO_Rate_Limiter::set_custom_limit('concurrent_auth', 200, 60);

        // Configurar cache agresivo
        if ($this->object_cache_enabled) {
            wp_cache_add_global_groups(array('sso_auth_cache', 'sso_user_cache', 'sso_plan_cache'));
        }

        // Configurar timeouts optimizados
        if (!defined('WP_HTTP_TIMEOUT')) {
            define('WP_HTTP_TIMEOUT', 30);
        }

        SSO_Logger::log("Configuración automática para alta concurrencia aplicada");
    }

    /**
     * Verificar si el sistema puede manejar alta concurrencia
     */
    public function validate_high_concurrency_readiness() {
        $checks = array();

        // Verificar memoria disponible
        $memory_limit = wp_convert_hr_to_bytes(ini_get('memory_limit'));
        $checks['memory'] = $memory_limit >= (512 * 1024 * 1024); // 512MB mínimo

        // Verificar cache de objetos
        $checks['object_cache'] = $this->object_cache_enabled;

        // Verificar extensiones PHP
        $checks['php_extensions'] = extension_loaded('redis') || extension_loaded('memcached');

        // Verificar configuración de base de datos
        global $wpdb;
        $max_connections = $wpdb->get_var("SHOW VARIABLES LIKE 'max_connections'");
        $checks['db_connections'] = ($max_connections && $max_connections >= 500);

        // Verificar índices de base de datos
        $checks['db_indexes'] = $this->verify_performance_indexes();

        $ready = !in_array(false, $checks, true);

        SSO_Logger::log("Verificación de preparación para alta concurrencia", array(
            'ready' => $ready,
            'checks' => $checks
        ));

        return array(
            'ready' => $ready,
            'checks' => $checks,
            'recommendations' => $this->get_performance_recommendations($checks)
        );
    }

    /**
     * Verificar índices de rendimiento
     */
    private function verify_performance_indexes() {
        global $wpdb;

        $required_indexes = array(
            $wpdb->prefix . 'sso_auth_logs' => array('idx_user_timestamp', 'idx_ip_timestamp'),
            $wpdb->prefix . 'sso_plan_sync_log' => array('idx_user_sync'),
            $wpdb->prefix . 'sso_error_logs' => array('idx_level_timestamp')
        );

        foreach ($required_indexes as $table => $indexes) {
            foreach ($indexes as $index) {
                $exists = $wpdb->get_var(
                    "SHOW INDEX FROM {$table} WHERE Key_name = '{$index}'"
                );
                if (!$exists) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Obtener recomendaciones de rendimiento
     */
    private function get_performance_recommendations($checks) {
        $recommendations = array();

        if (!$checks['memory']) {
            $recommendations[] = 'Aumentar memory_limit de PHP a al menos 512MB';
        }

        if (!$checks['object_cache']) {
            $recommendations[] = 'Instalar y configurar Redis o Memcached para object cache';
        }

        if (!$checks['php_extensions']) {
            $recommendations[] = 'Instalar extensión PHP para Redis o Memcached';
        }

        if (!$checks['db_connections']) {
            $recommendations[] = 'Aumentar max_connections de MySQL a al menos 500';
        }

        if (!$checks['db_indexes']) {
            $recommendations[] = 'Crear índices de base de datos optimizados';
        }

        return $recommendations;
    }

    /**
     * Limpiar cache de rendimiento
     */
    public function flush_performance_cache() {
        if ($this->object_cache_enabled) {
            wp_cache_flush_group('sso_auth_cache');
            wp_cache_flush_group('sso_user_cache');
            wp_cache_flush_group('sso_plan_cache');
        }

        SSO_Logger::log("Cache de rendimiento limpiado");
    }
}