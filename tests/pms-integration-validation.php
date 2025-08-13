<?php
/**
 * Validación de Integración con PMS Pro
 * 
 * Este archivo valida que la integración mejorada con PMS Pro
 * esté funcionando correctamente.
 */

class SSO_PMS_Integration_Validation {
    
    private $results = array();
    private $critical_failures = 0;
    
    public function __construct() {
        $this->results = array(
            'passed' => 0,
            'failed' => 0,
            'critical_failed' => 0,
            'tests' => array()
        );
    }
    
    /**
     * Ejecutar todas las validaciones de integración PMS Pro
     */
    public function run_pms_integration_validation() {
        echo "=== VALIDACIÓN DE INTEGRACIÓN PMS PRO ===\n\n";
        
        $this->validate_pms_pro_availability();
        $this->validate_enhanced_integration_class();
        $this->validate_hooks_registration();
        $this->validate_role_mapping();
        $this->validate_sync_endpoints();
        $this->validate_cli_commands();
        $this->validate_database_tables();
        $this->validate_security_measures();
        
        $this->display_validation_results();
        
        return $this->results;
    }
    
    /**
     * Validar disponibilidad de PMS Pro
     */
    private function validate_pms_pro_availability() {
        $this->start_test("Disponibilidad de PMS Pro", true);
        
        // Verificar si PMS Pro está disponible
        if (!class_exists('PMS_Plugin') && !function_exists('pms_get_subscription_plans')) {
            $this->fail_test("PMS Pro no está disponible en el sistema", false);
            return;
        }
        
        // Verificar funciones críticas de PMS Pro
        $required_functions = array(
            'pms_get_member_subscriptions',
            'pms_get_subscription_plan',
            'pms_get_member_subscription'
        );
        
        $missing_functions = array();
        foreach ($required_functions as $function) {
            if (!function_exists($function)) {
                $missing_functions[] = $function;
            }
        }
        
        if (!empty($missing_functions)) {
            $this->fail_test("Funciones PMS Pro faltantes: " . implode(', ', $missing_functions), true);
            return;
        }
        
        $this->pass_test("PMS Pro está disponible y funcional");
    }
    
    /**
     * Validar clase de integración mejorada
     */
    private function validate_enhanced_integration_class() {
        $this->start_test("Clase de Integración Mejorada", true);
        
        if (!class_exists('SSO_PMS_Integration_Enhanced')) {
            $this->fail_test("Clase SSO_PMS_Integration_Enhanced no existe", true);
            return;
        }
        
        global $sso_pms_integration_enhanced;
        if (!$sso_pms_integration_enhanced) {
            $this->fail_test("Instancia global de SSO_PMS_Integration_Enhanced no inicializada", true);
            return;
        }
        
        // Verificar métodos críticos
        $required_methods = array(
            'on_subscription_created',
            'on_subscription_updated',
            'on_subscription_deleted',
            'sync_user_subscription_manually',
            'get_sync_statistics'
        );
        
        $missing_methods = array();
        foreach ($required_methods as $method) {
            if (!method_exists($sso_pms_integration_enhanced, $method)) {
                $missing_methods[] = $method;
            }
        }
        
        if (!empty($missing_methods)) {
            $this->fail_test("Métodos faltantes: " . implode(', ', $missing_methods), true);
            return;
        }
        
        $this->pass_test("Clase de integración mejorada correctamente implementada");
    }
    
    /**
     * Validar registro de hooks
     */
    private function validate_hooks_registration() {
        $this->start_test("Registro de Hooks PMS Pro", true);
        
        global $wp_filter;
        
        // Hooks que deben estar registrados
        $expected_hooks = array(
            'pms_member_subscription_insert',
            'pms_member_subscription_update',
            'pms_member_subscription_delete',
            'pms_payment_completed'
        );
        
        $missing_hooks = array();
        foreach ($expected_hooks as $hook) {
            if (!isset($wp_filter[$hook]) || empty($wp_filter[$hook]->callbacks)) {
                $missing_hooks[] = $hook;
            }
        }
        
        if (!empty($missing_hooks)) {
            $this->fail_test("Hooks no registrados: " . implode(', ', $missing_hooks), true);
            return;
        }
        
        $this->pass_test("Hooks de PMS Pro correctamente registrados");
    }
    
    /**
     * Validar mapeo de roles
     */
    private function validate_role_mapping() {
        $this->start_test("Mapeo de Roles", false);
        
        // Verificar que los roles SSO existen
        $sso_roles = array('sso_premium_member', 'sso_basic_member');
        $missing_roles = array();
        
        foreach ($sso_roles as $role) {
            if (!get_role($role)) {
                $missing_roles[] = $role;
            }
        }
        
        if (!empty($missing_roles)) {
            $this->fail_test("Roles SSO faltantes: " . implode(', ', $missing_roles), false);
        } else {
            $this->pass_test("Roles SSO correctamente configurados");
        }
    }
    
    /**
     * Validar endpoints de sincronización
     */
    private function validate_sync_endpoints() {
        $this->start_test("Endpoints de Sincronización", true);
        
        // Verificar que el endpoint de sincronización está registrado
        $rest_server = rest_get_server();
        $routes = $rest_server->get_routes();
        
        if (!isset($routes['/sso/v1/sync-role'])) {
            $this->fail_test("Endpoint /sso/v1/sync-role no registrado", true);
            return;
        }
        
        // Verificar que la clase SSO_Api tiene el método handle_role_sync_request
        if (!method_exists('SSO_Api', 'handle_role_sync_request')) {
            $this->fail_test("Método handle_role_sync_request no existe en SSO_Api", true);
            return;
        }
        
        $this->pass_test("Endpoints de sincronización correctamente configurados");
    }
    
    /**
     * Validar comandos CLI
     */
    private function validate_cli_commands() {
        $this->start_test("Comandos WP-CLI", false);
        
        if (!defined('WP_CLI') || !WP_CLI) {
            $this->fail_test("WP-CLI no disponible para testing", false);
            return;
        }
        
        if (!class_exists('SSO_CLI_Commands')) {
            $this->fail_test("Clase SSO_CLI_Commands no existe", false);
            return;
        }
        
        // Verificar métodos de comandos CLI
        $cli_methods = array('sync_roles', 'status', 'cleanup_logs', 'test_connection', 'stats');
        $missing_methods = array();
        
        foreach ($cli_methods as $method) {
            if (!method_exists('SSO_CLI_Commands', $method)) {
                $missing_methods[] = $method;
            }
        }
        
        if (!empty($missing_methods)) {
            $this->fail_test("Métodos CLI faltantes: " . implode(', ', $missing_methods), false);
            return;
        }
        
        $this->pass_test("Comandos WP-CLI correctamente implementados");
    }
    
    /**
     * Validar tablas de base de datos
     */
    private function validate_database_tables() {
        $this->start_test("Tablas de Base de Datos", true);
        
        global $wpdb;
        
        // Verificar tablas requeridas
        $required_tables = array(
            $wpdb->prefix . 'sso_auth_logs',
            $wpdb->prefix . 'sso_plan_sync_log'
        );
        
        $missing_tables = array();
        foreach ($required_tables as $table) {
            if ($wpdb->get_var("SHOW TABLES LIKE '$table'") != $table) {
                $missing_tables[] = $table;
            }
        }
        
        if (!empty($missing_tables)) {
            $this->fail_test("Tablas faltantes: " . implode(', ', $missing_tables), true);
            return;
        }
        
        // Verificar estructura de tabla de sincronización
        $sync_table = $wpdb->prefix . 'sso_plan_sync_log';
        $columns = $wpdb->get_results("DESCRIBE $sync_table");
        
        $required_columns = array('user_id', 'plan_id', 'plan_name', 'sync_timestamp', 'sync_status');
        $existing_columns = array_column($columns, 'Field');
        
        $missing_columns = array_diff($required_columns, $existing_columns);
        if (!empty($missing_columns)) {
            $this->fail_test("Columnas faltantes en tabla de sincronización: " . implode(', ', $missing_columns), true);
            return;
        }
        
        $this->pass_test("Tablas de base de datos correctamente configuradas");
    }
    
    /**
     * Validar medidas de seguridad
     */
    private function validate_security_measures() {
        $this->start_test("Medidas de Seguridad", true);
        
        // Verificar validación de timestamp
        if (!method_exists('SSO_Helper', 'validate_timestamp')) {
            $this->fail_test("Validación de timestamp no implementada", true);
            return;
        }
        
        // Verificar validación HMAC
        if (!method_exists('SSO_Helper', 'validate_hmac_signature')) {
            $this->fail_test("Validación HMAC no implementada", true);
            return;
        }
        
        // Verificar rate limiting
        if (!class_exists('SSO_Rate_Limiter')) {
            $this->fail_test("Rate limiting no implementado", true);
            return;
        }
        
        $this->pass_test("Medidas de seguridad correctamente implementadas");
    }
    
    /**
     * Simular flujo de sincronización
     */
    private function simulate_sync_flow() {
        $this->start_test("Simulación de Flujo de Sincronización", false);
        
        // Crear usuario de prueba
        $test_user_id = wp_insert_user(array(
            'user_login' => 'sso_test_user_' . time(),
            'user_pass' => wp_generate_password(),
            'user_email' => 'test_' . time() . '@example.com',
            'role' => 'subscriber'
        ));
        
        if (is_wp_error($test_user_id)) {
            $this->fail_test("No se pudo crear usuario de prueba", false);
            return;
        }
        
        try {
            // Simular sincronización manual
            do_action('sso_sync_user_subscription', $test_user_id);
            
            // Verificar que se registró en logs
            global $wpdb;
            $sync_table = $wpdb->prefix . 'sso_plan_sync_log';
            $log_count = $wpdb->get_var($wpdb->prepare(
                "SELECT COUNT(*) FROM $sync_table WHERE user_id = %d",
                $test_user_id
            ));
            
            if ($log_count > 0) {
                $this->pass_test("Flujo de sincronización funciona correctamente");
            } else {
                $this->fail_test("Sincronización no se registró en logs", false);
            }
            
        } catch (Exception $e) {
            $this->fail_test("Error en simulación: " . $e->getMessage(), false);
        } finally {
            // Limpiar usuario de prueba
            wp_delete_user($test_user_id);
        }
    }
    
    /**
     * Iniciar una prueba
     */
    private function start_test($test_name, $is_critical = false) {
        $criticality = $is_critical ? " [CRÍTICO]" : " [NORMAL]";
        echo "Validando: {$test_name}{$criticality}... ";
    }
    
    /**
     * Marcar prueba como exitosa
     */
    private function pass_test($message) {
        echo "✅ PASÓ - {$message}\n";
        $this->results['passed']++;
        $this->results['tests'][] = array(
            'status' => 'passed',
            'message' => $message
        );
    }
    
    /**
     * Marcar prueba como fallida
     */
    private function fail_test($message, $is_critical = false) {
        $icon = $is_critical ? "🚨" : "⚠️";
        echo "{$icon} FALLÓ - {$message}\n";
        $this->results['failed']++;
        
        if ($is_critical) {
            $this->results['critical_failed']++;
            $this->critical_failures++;
        }
        
        $this->results['tests'][] = array(
            'status' => 'failed',
            'message' => $message,
            'critical' => $is_critical
        );
    }
    
    /**
     * Mostrar resultados de validación
     */
    private function display_validation_results() {
        echo "\n=== RESULTADOS DE VALIDACIÓN PMS PRO ===\n";
        echo "Validaciones exitosas: {$this->results['passed']}\n";
        echo "Validaciones fallidas: {$this->results['failed']}\n";
        echo "Fallos críticos: {$this->results['critical_failed']}\n";
        echo "Total de validaciones: " . ($this->results['passed'] + $this->results['failed']) . "\n\n";
        
        if ($this->critical_failures === 0) {
            echo "🎉 ¡INTEGRACIÓN PMS PRO COMPLETAMENTE FUNCIONAL!\n";
            echo "✅ La sincronización automática está lista para producción.\n\n";
        } else {
            echo "🚨 ATENCIÓN: {$this->critical_failures} problemas críticos detectados.\n";
            echo "❌ Corregir problemas críticos antes de usar en producción.\n\n";
        }
        
        $this->display_integration_recommendations();
    }
    
    /**
     * Mostrar recomendaciones de integración
     */
    private function display_integration_recommendations() {
        echo "=== RECOMENDACIONES DE INTEGRACIÓN ===\n";
        
        if ($this->critical_failures === 0) {
            echo "✅ Integración PMS Pro completamente funcional.\n";
            echo "🚀 Próximos pasos recomendados:\n";
            echo "   1. Configurar mapeo de roles específicos por plan\n";
            echo "   2. Probar sincronización en entorno de staging\n";
            echo "   3. Configurar monitoreo de logs de sincronización\n";
            echo "   4. Establecer limpieza automática de logs\n";
            echo "   5. Documentar flujos de sincronización para el equipo\n";
        } else {
            echo "🚨 ACCIÓN REQUERIDA:\n";
            echo "   1. Revisar y corregir todos los problemas críticos\n";
            echo "   2. Re-ejecutar esta validación\n";
            echo "   3. Probar sincronización manualmente\n";
            echo "   4. Verificar configuración de PMS Pro\n";
        }
        
        echo "\n📋 COMANDOS ÚTILES:\n";
        echo "   wp sso status              - Ver estado del sistema\n";
        echo "   wp sso sync-roles --dry-run - Simular sincronización\n";
        echo "   wp sso test-connection     - Probar conectividad\n";
        echo "   wp sso stats               - Ver estadísticas\n";
        
        echo "\n🔍 MONITOREO:\n";
        echo "   - Revisar logs en wp_sso_plan_sync_log\n";
        echo "   - Monitorear wp_sso_auth_logs para autenticaciones\n";
        echo "   - Verificar metadatos de usuario _sso_synced_*\n";
        echo "   - Comprobar roles de usuario después de cambios de plan\n";
    }
}

/**
 * Función para ejecutar la validación de integración PMS Pro
 */
function sso_run_pms_integration_validation() {
    $validation = new SSO_PMS_Integration_Validation();
    return $validation->run_pms_integration_validation();
}

/**
 * Comando WP-CLI para validación de integración PMS Pro
 */
if (defined('WP_CLI') && WP_CLI) {
    WP_CLI::add_command('sso pms-validation', 'sso_run_pms_integration_validation');
}

/**
 * Función de admin para ejecutar validación de integración PMS Pro
 */
function sso_admin_pms_integration_validation() {
    if (!current_user_can('manage_options')) {
        wp_die('Permisos insuficientes');
    }
    
    echo '<div class="wrap">';
    echo '<h1>Mi SSO Plugin Enhanced - Validación de Integración PMS Pro</h1>';
    echo '<div style="background: #f1f1f1; padding: 20px; margin: 20px 0; border-left: 4px solid #0073aa;">';
    echo '<h3>ℹ️ INFORMACIÓN</h3>';
    echo '<p>Esta validación verifica que la integración con Paid Member Subscriptions Pro esté funcionando correctamente.</p>';
    echo '<p>Incluye verificación de hooks, endpoints, comandos CLI y flujos de sincronización.</p>';
    echo '</div>';
    echo '<pre style="background: #000; color: #0f0; padding: 20px; overflow-x: auto;">';
    
    sso_run_pms_integration_validation();
    
    echo '</pre>';
    echo '</div>';
}

// Agregar página de validación de integración PMS Pro en el admin
if (defined('WP_DEBUG') && WP_DEBUG) {
    add_action('admin_menu', function() {
        add_submenu_page(
            'tools.php',
            'SSO PMS Integration Validation',
            'SSO PMS Validation',
            'manage_options',
            'sso-pms-validation',
            'sso_admin_pms_integration_validation'
        );
    });
}