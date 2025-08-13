<?php

/**
 * Comandos WP-CLI para Mi SSO Plugin Enhanced
 * 
 * Proporciona comandos de línea de comandos para gestión y sincronización
 */
class SSO_CLI_Commands {

    /**
     * Sincronizar roles de todos los usuarios basados en sus suscripciones PMS Pro
     * 
     * ## OPTIONS
     * 
     * [--user-id=<user_id>]
     * : ID específico de usuario a sincronizar
     * 
     * [--dry-run]
     * : Ejecutar sin hacer cambios reales
     * 
     * [--force]
     * : Forzar sincronización incluso para usuarios sin suscripciones activas
     * 
     * ## EXAMPLES
     * 
     *     wp sso sync-roles
     *     wp sso sync-roles --user-id=123
     *     wp sso sync-roles --dry-run
     * 
     * @param array $args
     * @param array $assoc_args
     */
    public function sync_roles($args, $assoc_args) {
        global $sso_pms_integration_enhanced;
        
        if (!$sso_pms_integration_enhanced) {
            WP_CLI::error('La integración mejorada con PMS Pro no está disponible.');
        }

        $dry_run = isset($assoc_args['dry-run']);
        $force = isset($assoc_args['force']);
        $user_id = isset($assoc_args['user-id']) ? intval($assoc_args['user-id']) : null;

        if ($dry_run) {
            WP_CLI::line('🔍 MODO DRY-RUN: No se realizarán cambios reales');
        }

        if ($user_id) {
            // Sincronizar usuario específico
            $this->sync_single_user($user_id, $dry_run, $force);
        } else {
            // Sincronizar todos los usuarios
            $this->sync_all_users($dry_run, $force);
        }
    }

    /**
     * Verificar el estado de sincronización del sistema SSO
     * 
     * ## EXAMPLES
     * 
     *     wp sso status
     * 
     * @param array $args
     * @param array $assoc_args
     */
    public function status($args, $assoc_args) {
        $settings = get_option('sso_plugin_settings', array());
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : 'no configurado';

        WP_CLI::line('=== ESTADO DEL SISTEMA SSO ===');
        WP_CLI::line('');
        WP_CLI::line('🔧 Configuración:');
        WP_CLI::line("   Rol del sitio: {$role}");
        WP_CLI::line('   PMS Pro activo: ' . (class_exists('PMS_Plugin') ? '✅ Sí' : '❌ No'));
        WP_CLI::line('   Versión del plugin: ' . MI_SSO_PLUGIN_VERSION);

        if ($role === 'host') {
            $this->show_host_status($settings);
        } elseif ($role === 'client') {
            $this->show_client_status($settings);
        }

        $this->show_sync_statistics();
    }

    /**
     * Limpiar logs antiguos del sistema SSO
     * 
     * ## OPTIONS
     * 
     * [--days=<days>]
     * : Número de días de retención (por defecto: 30)
     * 
     * [--confirm]
     * : Confirmar la eliminación sin preguntar
     * 
     * ## EXAMPLES
     * 
     *     wp sso cleanup-logs --days=7 --confirm
     * 
     * @param array $args
     * @param array $assoc_args
     */
    public function cleanup_logs($args, $assoc_args) {
        $days = isset($assoc_args['days']) ? intval($assoc_args['days']) : 30;
        $confirm = isset($assoc_args['confirm']);

        if (!$confirm) {
            WP_CLI::confirm("¿Eliminar logs de más de {$days} días?");
        }

        global $wpdb;
        
        $cutoff_date = date('Y-m-d H:i:s', strtotime("-{$days} days"));
        
        // Limpiar logs de autenticación
        $auth_logs_table = $wpdb->prefix . 'sso_auth_logs';
        $deleted_auth = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$auth_logs_table} WHERE timestamp < %s",
            $cutoff_date
        ));
        
        // Limpiar logs de sincronización
        $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';
        $deleted_sync = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$sync_logs_table} WHERE sync_timestamp < %s",
            $cutoff_date
        ));

        WP_CLI::success("Logs limpiados: {$deleted_auth} logs de autenticación y {$deleted_sync} logs de sincronización eliminados.");
    }

    /**
     * Probar conectividad con sitios Cliente o Host
     * 
     * ## OPTIONS
     * 
     * [--url=<url>]
     * : URL específica a probar
     * 
     * ## EXAMPLES
     * 
     *     wp sso test-connection
     *     wp sso test-connection --url=https://cliente.ejemplo.com
     * 
     * @param array $args
     * @param array $assoc_args
     */
    public function test_connection($args, $assoc_args) {
        $settings = get_option('sso_plugin_settings', array());
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';
        $secret_key = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';

        if (empty($secret_key)) {
            WP_CLI::error('Clave secreta no configurada.');
        }

        if (isset($assoc_args['url'])) {
            // Probar URL específica
            $this->test_single_connection($assoc_args['url'], $secret_key);
        } else {
            // Probar según configuración
            if ($role === 'host') {
                $this->test_client_connections($settings, $secret_key);
            } elseif ($role === 'client') {
                $this->test_host_connection($settings, $secret_key);
            } else {
                WP_CLI::error('Rol del sitio no configurado.');
            }
        }
    }

    /**
     * Mostrar estadísticas detalladas de sincronización
     * 
     * ## EXAMPLES
     * 
     *     wp sso stats
     * 
     * @param array $args
     * @param array $assoc_args
     */
    public function stats($args, $assoc_args) {
        global $sso_pms_integration_enhanced;
        
        if (!$sso_pms_integration_enhanced) {
            WP_CLI::error('La integración mejorada con PMS Pro no está disponible.');
        }

        $stats = $sso_pms_integration_enhanced->get_sync_statistics();
        
        WP_CLI::line('=== ESTADÍSTICAS DE SINCRONIZACIÓN ===');
        WP_CLI::line('');
        WP_CLI::line('📊 Resumen:');
        WP_CLI::line("   Total de sincronizaciones: {$stats['total_syncs']}");
        WP_CLI::line("   Sincronizaciones exitosas: {$stats['successful_syncs']}");
        WP_CLI::line("   Sincronizaciones fallidas: {$stats['failed_syncs']}");
        WP_CLI::line("   Usuarios únicos sincronizados: {$stats['unique_users']}");
        WP_CLI::line("   Última sincronización: " . ($stats['last_sync'] ?: 'Nunca'));

        if ($stats['total_syncs'] > 0) {
            $success_rate = round(($stats['successful_syncs'] / $stats['total_syncs']) * 100, 2);
            WP_CLI::line("   Tasa de éxito: {$success_rate}%");
        }

        $this->show_recent_sync_activity();
    }

    /**
     * Sincronizar usuario específico
     */
    private function sync_single_user($user_id, $dry_run, $force) {
        global $sso_pms_integration_enhanced;
        
        $user = get_user_by('id', $user_id);
        if (!$user) {
            WP_CLI::error("Usuario con ID {$user_id} no encontrado.");
        }

        WP_CLI::line("🔄 Sincronizando usuario: {$user->user_email} (ID: {$user_id})");

        if ($dry_run) {
            WP_CLI::line('   [DRY-RUN] Simulando sincronización...');
            // Aquí iría la lógica de simulación
            WP_CLI::success('   [DRY-RUN] Sincronización simulada completada.');
        } else {
            do_action('sso_sync_user_subscription', $user_id);
            WP_CLI::success("   Usuario {$user->user_email} sincronizado exitosamente.");
        }
    }

    /**
     * Sincronizar todos los usuarios
     */
    private function sync_all_users($dry_run, $force) {
        $users = get_users(array('fields' => array('ID', 'user_email')));
        $total_users = count($users);
        
        WP_CLI::line("🔄 Sincronizando {$total_users} usuarios...");
        
        $progress = WP_CLI\Utils\make_progress_bar('Sincronizando usuarios', $total_users);
        
        $synced = 0;
        $errors = 0;
        
        foreach ($users as $user) {
            try {
                if (!$dry_run) {
                    do_action('sso_sync_user_subscription', $user->ID);
                }
                $synced++;
            } catch (Exception $e) {
                $errors++;
                WP_CLI::warning("Error sincronizando usuario {$user->user_email}: " . $e->getMessage());
            }
            
            $progress->tick();
        }
        
        $progress->finish();
        
        if ($dry_run) {
            WP_CLI::success("[DRY-RUN] Sincronización simulada completada para {$total_users} usuarios.");
        } else {
            WP_CLI::success("Sincronización completada: {$synced} exitosos, {$errors} errores.");
        }
    }

    /**
     * Mostrar estado del Host
     */
    private function show_host_status($settings) {
        WP_CLI::line('');
        WP_CLI::line('🏠 Estado del Host:');
        
        $allowed_clients = isset($settings['sso_allowed_clients']) ? trim($settings['sso_allowed_clients']) : '';
        $clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients)));
        
        WP_CLI::line('   Clientes configurados: ' . count($clients_list));
        
        if (!empty($clients_list)) {
            foreach ($clients_list as $client) {
                WP_CLI::line("     - {$client}");
            }
        }
    }

    /**
     * Mostrar estado del Cliente
     */
    private function show_client_status($settings) {
        WP_CLI::line('');
        WP_CLI::line('💻 Estado del Cliente:');
        
        $host_url = isset($settings['sso_host_url']) ? $settings['sso_host_url'] : 'No configurado';
        WP_CLI::line("   Host configurado: {$host_url}");
        
        $slo_enabled = isset($settings['sso_slo_enabled']) ? $settings['sso_slo_enabled'] : false;
        WP_CLI::line('   SLO habilitado: ' . ($slo_enabled ? '�� Sí' : '❌ No'));
    }

    /**
     * Mostrar estadísticas de sincronización
     */
    private function show_sync_statistics() {
        global $wpdb;
        
        $auth_logs_table = $wpdb->prefix . 'sso_auth_logs';
        $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';
        
        $auth_count = $wpdb->get_var("SELECT COUNT(*) FROM {$auth_logs_table}");
        $sync_count = $wpdb->get_var("SELECT COUNT(*) FROM {$sync_logs_table}");
        
        WP_CLI::line('');
        WP_CLI::line('📈 Estadísticas:');
        WP_CLI::line("   Logs de autenticación: {$auth_count}");
        WP_CLI::line("   Logs de sincronización: {$sync_count}");
    }

    /**
     * Probar conexión con Host
     */
    private function test_host_connection($settings, $secret_key) {
        $host_url = isset($settings['sso_host_url']) ? $settings['sso_host_url'] : '';
        
        if (empty($host_url)) {
            WP_CLI::error('URL del Host no configurada.');
        }

        WP_CLI::line("🔗 Probando conexión con Host: {$host_url}");
        $this->test_single_connection($host_url, $secret_key);
    }

    /**
     * Probar conexiones con Clientes
     */
    private function test_client_connections($settings, $secret_key) {
        $allowed_clients = isset($settings['sso_allowed_clients']) ? trim($settings['sso_allowed_clients']) : '';
        $clients_list = array_filter(array_map('trim', explode("\n", $allowed_clients)));
        
        if (empty($clients_list)) {
            WP_CLI::error('No hay clientes configurados.');
        }

        WP_CLI::line('🔗 Probando conexiones con Clientes:');
        
        foreach ($clients_list as $client_url) {
            WP_CLI::line("   Probando: {$client_url}");
            $this->test_single_connection($client_url, $secret_key);
        }
    }

    /**
     * Probar conexión individual
     */
    private function test_single_connection($url, $secret_key) {
        $test_url = trailingslashit($url) . 'wp-json/sso/v1/status';
        
        $response = wp_remote_get($test_url, array(
            'body' => array('client_secret' => $secret_key),
            'timeout' => 10,
            'sslverify' => true,
        ));

        if (is_wp_error($response)) {
            WP_CLI::error("   ❌ Error de conexión: " . $response->get_error_message());
        } else {
            $response_code = wp_remote_retrieve_response_code($response);
            $response_body = wp_remote_retrieve_body($response);
            $data = json_decode($response_body, true);

            if ($response_code === 200 && isset($data['status']) && $data['status'] === 'active') {
                WP_CLI::success("   ✅ Conexión exitosa - Versión: " . ($data['plugin_version'] ?? 'Desconocida'));
            } else {
                WP_CLI::warning("   ⚠️  Respuesta inesperada - Código: {$response_code}");
            }
        }
    }

    /**
     * Mostrar actividad reciente de sincronización
     */
    private function show_recent_sync_activity() {
        global $wpdb;
        
        $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';
        
        $recent_syncs = $wpdb->get_results("
            SELECT user_id, plan_name, sync_timestamp, sync_status 
            FROM {$sync_logs_table} 
            ORDER BY sync_timestamp DESC 
            LIMIT 5
        ");

        if (!empty($recent_syncs)) {
            WP_CLI::line('');
            WP_CLI::line('🕒 Actividad reciente:');
            
            foreach ($recent_syncs as $sync) {
                $status_icon = $sync->sync_status === 'success' ? '✅' : '❌';
                WP_CLI::line("   {$status_icon} Usuario {$sync->user_id} - {$sync->plan_name} - {$sync->sync_timestamp}");
            }
        }
    }
}

// Registrar comandos WP-CLI
if (defined('WP_CLI') && WP_CLI) {
    WP_CLI::add_command('sso', 'SSO_CLI_Commands');
}