<?php

class SSO_Core {

    protected $loader;
    protected $plugin_name;
    protected $version;

    public function __construct() {
        $this->plugin_name = 'mi-sso-plugin-enhanced';
        $this->version = MI_SSO_PLUGIN_VERSION;

        $this->load_dependencies();
        $this->set_locale();
        $this->define_admin_hooks();
        $this->define_public_hooks();
    }

    private function load_dependencies() {
        // Cargar clases auxiliares
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-helper.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-logger.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-rate-limiter.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-validator.php';
        
        // Cargar optimizador de rendimiento para alta concurrencia
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-performance-optimizer.php';
        
        // Cargar clases principales
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-settings.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-api.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-host.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-client.php';
        
        // Cargar nueva clase de integraci��n con PMS Pro
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-pms-integration.php';
        
        // Cargar integración mejorada con PMS Pro
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-pms-integration-enhanced.php';
        
        // Cargar clases adicionales
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-logout-handler.php';
        require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-security.php';
        
        // Cargar comandos WP-CLI
        if (defined('WP_CLI') && WP_CLI) {
            require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-cli-commands.php';
        }
    }

    private function set_locale() {
        add_action('plugins_loaded', array($this, 'load_plugin_textdomain'));
    }

    public function load_plugin_textdomain() {
        load_plugin_textdomain(
            'mi-sso-plugin',
            false,
            dirname(dirname(plugin_basename(__FILE__))) . '/languages/'
        );
    }

    private function define_admin_hooks() {
        // Inicializar configuraciones de administración
        $plugin_admin_settings = new SSO_Settings();
        
        // Hook para limpiar logs antiguos
        add_action('wp_scheduled_delete', array($this, 'cleanup_old_logs'));
        
        // Hook para mostrar avisos de administración
        add_action('admin_notices', array($this, 'admin_notices'));
        
        // Hook para verificar dependencias
        add_action('admin_init', array($this, 'check_dependencies'));
    }

    private function define_public_hooks() {
        // Inicializar optimizador de rendimiento
        $performance_optimizer = SSO_Performance_Optimizer::get_instance();
        
        // Auto-configurar para alta concurrencia si es necesario
        $readiness = $performance_optimizer->validate_high_concurrency_readiness();
        if (!$readiness['ready']) {
            $performance_optimizer->auto_configure_for_high_load();
            SSO_Logger::log("Auto-configuración para alta concurrencia aplicada", $readiness['recommendations']);
        }
        
        // Registrar API REST
        $plugin_api = new SSO_Api();
        add_action('rest_api_init', array($plugin_api, 'register_routes'));

        // Hooks para autenticación SSO
        $settings = get_option('sso_plugin_settings');
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';

        if ('client' === $role) {
            $plugin_client = new SSO_Client();
            add_filter('authenticate', array($plugin_client, 'attempt_sso_login'), 30, 3);
            
            // Hook para Single Log-Out
            if (isset($settings['sso_slo_enabled']) && $settings['sso_slo_enabled']) {
                add_action('wp_logout', array($this, 'handle_slo_logout'));
            }
        }

        // Hooks para seguridad
        $security = new SSO_Security();
        add_action('init', array($security, 'init_security_measures'));
        
        // Hook para limpieza automática de logs
        if (!wp_next_scheduled('sso_cleanup_logs')) {
            wp_schedule_event(time(), 'daily', 'sso_cleanup_logs');
        }
        add_action('sso_cleanup_logs', array($this, 'cleanup_old_logs'));
        
        // Hook para monitoreo de rendimiento
        if (!wp_next_scheduled('sso_performance_check')) {
            wp_schedule_event(time(), 'hourly', 'sso_performance_check');
        }
        add_action('sso_performance_check', array($this, 'monitor_performance'));
        
        // Hooks para integración con PMS Pro (solo en Host)
        if ('host' === $role && mi_sso_is_pms_active()) {
            $this->init_pms_integration_hooks();
        }
    }

    /**
     * Inicializar hooks específicos para la integración con PMS Pro
     */
    private function init_pms_integration_hooks() {
        $pms_integration = new SSO_PMS_Integration();
        
        // Hook para sincronizar roles cuando cambia una suscripción
        add_action('pms_member_subscription_update', array($this, 'on_pms_subscription_change'), 10, 3);
        add_action('pms_member_subscription_insert', array($this, 'on_pms_subscription_change'), 10, 2);
        
        // Hook para limpiar metadatos cuando se elimina una suscripción
        add_action('pms_member_subscription_delete', array($this, 'on_pms_subscription_delete'), 10, 1);
    }

    /**
     * Manejar cambios en suscripciones de PMS Pro
     */
    public function on_pms_subscription_change($subscription_id, $data = array(), $old_data = array()) {
        // Obtener la suscripción
        if (function_exists('pms_get_member_subscription')) {
            $subscription = pms_get_member_subscription($subscription_id);
            
            if ($subscription && $subscription->user_id) {
                $pms_integration = new SSO_PMS_Integration();
                
                // Sincronizar roles del usuario basados en su nuevo plan
                $pms_integration->sync_user_roles_from_plan($subscription->user_id);
                
                SSO_Logger::log("Roles sincronizados automáticamente para usuario ID {$subscription->user_id} debido a cambio en suscripción ID {$subscription_id}");
            }
        }
    }

    /**
     * Manejar eliminación de suscripciones de PMS Pro
     */
    public function on_pms_subscription_delete($subscription_id) {
        // Limpiar metadatos relacionados con SSO cuando se elimina una suscripción
        if (function_exists('pms_get_member_subscription')) {
            $subscription = pms_get_member_subscription($subscription_id);
            
            if ($subscription && $subscription->user_id) {
                delete_user_meta($subscription->user_id, '_sso_synced_plan_id');
                delete_user_meta($subscription->user_id, '_sso_synced_plan_name');
                delete_user_meta($subscription->user_id, '_sso_synced_plan_status');
                delete_user_meta($subscription->user_id, '_sso_synced_plan_expiration');
                
                SSO_Logger::log("Metadatos SSO limpiados para usuario ID {$subscription->user_id} debido a eliminación de suscripción ID {$subscription_id}");
            }
        }
    }

    /**
     * Manejar Single Log-Out cuando un usuario cierra sesión
     */
    public function handle_slo_logout($user_id) {
        $user = get_user_by('id', $user_id);
        if (!$user) {
            return;
        }

        $settings = get_option('sso_plugin_settings');
        $host_url = isset($settings['sso_host_url']) ? $settings['sso_host_url'] : '';
        $secret_key = isset($settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($settings['sso_secret_key']) : '';

        if (empty($host_url) || empty($secret_key)) {
            return;
        }

        // Notificar al Host sobre el logout para que propague a otros Clientes
        $logout_url = trailingslashit($host_url) . 'wp-json/sso/v1/logout';
        
        $body = array(
            'user_email' => $user->user_email,
            'client_secret' => $secret_key,
            'initiator_url' => home_url(),
        );

        $args = array(
            'body' => $body,
            'timeout' => 5,
            'blocking' => false, // No bloquear el logout del usuario
            'sslverify' => true,
        );

        wp_remote_post($logout_url, $args);
        
        SSO_Logger::log("SLO iniciado para usuario {$user->user_email} desde " . home_url());
    }

    /**
     * Limpiar logs antiguos
     */
    public function cleanup_old_logs() {
        $settings = get_option('sso_plugin_settings');
        $retention_days = isset($settings['sso_log_retention_days']) ? $settings['sso_log_retention_days'] : 30;
        
        global $wpdb;
        
        // Limpiar logs de autenticación
        $auth_logs_table = $wpdb->prefix . 'sso_auth_logs';
        $cutoff_date = date('Y-m-d H:i:s', strtotime("-{$retention_days} days"));
        
        $deleted_auth = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$auth_logs_table} WHERE timestamp < %s",
            $cutoff_date
        ));
        
        // Limpiar logs de sincronización de planes
        $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';
        
        $deleted_sync = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$sync_logs_table} WHERE sync_timestamp < %s",
            $cutoff_date
        ));
        
        if ($deleted_auth > 0 || $deleted_sync > 0) {
            SSO_Logger::log("Limpieza de logs completada: {$deleted_auth} logs de autenticación y {$deleted_sync} logs de sincronización eliminados");
        }
    }

    /**
     * Verificar dependencias del plugin usando el validador
     */
    public function check_dependencies() {
        $validation = SSO_Validator::validate_system_environment();
        
        if (!$validation['valid']) {
            foreach ($validation['errors'] as $error) {
                add_action('admin_notices', function() use ($error) {
                    echo '<div class="notice notice-error"><p><strong>Mi SSO Plugin Enhanced:</strong> ' . esc_html($error) . '</p></div>';
                });
            }
        }
        
        if (!empty($validation['warnings'])) {
            foreach ($validation['warnings'] as $warning) {
                add_action('admin_notices', function() use ($warning) {
                    echo '<div class="notice notice-warning"><p><strong>Mi SSO Plugin Enhanced:</strong> ' . esc_html($warning) . '</p></div>';
                });
            }
        }
        
        // Validar configuración del plugin si está configurado
        $settings = get_option('sso_plugin_settings', array());
        if (!empty($settings['sso_role'])) {
            $config_validation = SSO_Validator::validate_plugin_settings($settings);
            if (!empty($config_validation)) {
                foreach ($config_validation as $error) {
                    add_action('admin_notices', function() use ($error) {
                        echo '<div class="notice notice-warning"><p><strong>Mi SSO Plugin Enhanced:</strong> ' . esc_html($error) . '</p></div>';
                    });
                }
            }
        }
    }

    /**
     * Mostrar avisos de administración
     */
    public function admin_notices() {
        $settings = get_option('sso_plugin_settings');
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';
        
        // Aviso si no se ha configurado el rol
        if (empty($role)) {
            echo '<div class="notice notice-warning is-dismissible">';
            echo '<p><strong>Mi SSO Plugin Enhanced:</strong> Por favor, configure el rol del sitio (Host o Cliente) en la <a href="' . admin_url('options-general.php?page=sso-plugin-settings') . '">página de configuración</a>.</p>';
            echo '</div>';
            return;
        }
        
        // Avisos específicos para Host
        if ($role === 'host') {
            $allowed_clients = isset($settings['sso_allowed_clients']) ? trim($settings['sso_allowed_clients']) : '';
            if (empty($allowed_clients)) {
                echo '<div class="notice notice-warning is-dismissible">';
                echo '<p><strong>Mi SSO Plugin Enhanced:</strong> Configure los clientes autorizados en la <a href="' . admin_url('options-general.php?page=sso-plugin-settings') . '">página de configuración</a>.</p>';
                echo '</div>';
            }
        }
        
        // Avisos específicos para Cliente
        if ($role === 'client') {
            $host_url = isset($settings['sso_host_url']) ? trim($settings['sso_host_url']) : '';
            if (empty($host_url)) {
                echo '<div class="notice notice-warning is-dismissible">';
                echo '<p><strong>Mi SSO Plugin Enhanced:</strong> Configure la URL del Host en la <a href="' . admin_url('options-general.php?page=sso-plugin-settings') . '">página de configuración</a>.</p>';
                echo '</div>';
            }
        }
        
        // Aviso si no se ha configurado la clave secreta
        $secret_key = isset($settings['sso_secret_key']) ? $settings['sso_secret_key'] : '';
        if (empty($secret_key)) {
            echo '<div class="notice notice-error is-dismissible">';
            echo '<p><strong>Mi SSO Plugin Enhanced:</strong> Configure la clave secreta compartida en la <a href="' . admin_url('options-general.php?page=sso-plugin-settings') . '">página de configuración</a>.</p>';
            echo '</div>';
        }
    }

    /**
     * Monitorear rendimiento del sistema
     */
    public function monitor_performance() {
        $performance_optimizer = SSO_Performance_Optimizer::get_instance();
        $metrics = $performance_optimizer->get_performance_metrics();
        
        // Log de métricas de rendimiento
        SSO_Logger::log("Métricas de rendimiento", $metrics);
        
        // Alertas si el rendimiento está degradado
        if ($metrics['memory_usage'] > (256 * 1024 * 1024)) { // 256MB
            SSO_Logger::log("ADVERTENCIA: Alto uso de memoria detectado: " . size_format($metrics['memory_usage']));
        }
        
        // Limpiar cache si es necesario
        if ($metrics['memory_usage'] > (512 * 1024 * 1024)) { // 512MB
            $performance_optimizer->flush_performance_cache();
            SSO_Logger::log("Cache de rendimiento limpiado debido a alto uso de memoria");
        }
    }

    public function run() {
        // Verificar preparación para alta concurrencia
        $performance_optimizer = SSO_Performance_Optimizer::get_instance();
        $readiness = $performance_optimizer->validate_high_concurrency_readiness();
        
        if ($readiness['ready']) {
            SSO_Logger::log("Mi SSO Plugin Enhanced v{$this->version} iniciado correctamente - OPTIMIZADO PARA ALTA CONCURRENCIA");
        } else {
            SSO_Logger::log("Mi SSO Plugin Enhanced v{$this->version} iniciado - Recomendaciones de rendimiento disponibles", $readiness['recommendations']);
        }
    }

    public function get_plugin_name() {
        return $this->plugin_name;
    }

    public function get_version() {
        return $this->version;
    }
}

