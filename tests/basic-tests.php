<?php
/**
 * Mi SSO Plugin Enhanced - Pruebas Básicas
 * 
 * Este archivo contiene pruebas básicas para verificar el funcionamiento
 * del plugin SSO Enhanced. Ejecutar desde WP-CLI o mediante función de admin.
 */

class SSO_Basic_Tests {
    
    private $results = array();
    
    public function __construct() {
        $this->results = array(
            'passed' => 0,
            'failed' => 0,
            'tests' => array()
        );
    }
    
    /**
     * Ejecutar todas las pruebas
     */
    public function run_all_tests() {
        echo "=== Mi SSO Plugin Enhanced - Pruebas Básicas ===\n\n";
        
        $this->test_plugin_activation();
        $this->test_class_loading();
        $this->test_database_tables();
        $this->test_settings_functionality();
        $this->test_pms_integration();
        $this->test_api_endpoints();
        $this->test_security_measures();
        
        $this->display_results();
        
        return $this->results;
    }
    
    /**
     * Verificar que el plugin está activado correctamente
     */
    private function test_plugin_activation() {
        $this->start_test("Activación del Plugin");
        
        // Verificar constantes
        if (!defined('MI_SSO_PLUGIN_VERSION')) {
            $this->fail_test("Constante MI_SSO_PLUGIN_VERSION no definida");
            return;
        }
        
        if (!defined('MI_SSO_PLUGIN_PATH')) {
            $this->fail_test("Constante MI_SSO_PLUGIN_PATH no definida");
            return;
        }
        
        // Verificar que las funciones principales existen
        if (!function_exists('run_mi_sso_plugin')) {
            $this->fail_test("Función run_mi_sso_plugin no existe");
            return;
        }
        
        if (!function_exists('mi_sso_is_pms_active')) {
            $this->fail_test("Función mi_sso_is_pms_active no existe");
            return;
        }
        
        $this->pass_test("Plugin activado correctamente");
    }
    
    /**
     * Verificar que las clases se cargan correctamente
     */
    private function test_class_loading() {
        $this->start_test("Carga de Clases");
        
        $required_classes = array(
            'SSO_Core',
            'SSO_Host',
            'SSO_Client',
            'SSO_Api',
            'SSO_Settings',
            'SSO_PMS_Integration',
            'SSO_Helper',
            'SSO_Logger'
        );
        
        $missing_classes = array();
        
        foreach ($required_classes as $class) {
            if (!class_exists($class)) {
                $missing_classes[] = $class;
            }
        }
        
        if (!empty($missing_classes)) {
            $this->fail_test("Clases faltantes: " . implode(', ', $missing_classes));
            return;
        }
        
        $this->pass_test("Todas las clases cargadas correctamente");
    }
    
    /**
     * Verificar que las tablas de base de datos existen
     */
    private function test_database_tables() {
        $this->start_test("Tablas de Base de Datos");
        
        global $wpdb;
        
        $required_tables = array(
            $wpdb->prefix . 'sso_auth_logs',
            $wpdb->prefix . 'sso_plan_sync_log'
        );
        
        $missing_tables = array();
        
        foreach ($required_tables as $table) {
            $table_exists = $wpdb->get_var("SHOW TABLES LIKE '{$table}'");
            if ($table_exists !== $table) {
                $missing_tables[] = $table;
            }
        }
        
        if (!empty($missing_tables)) {
            $this->fail_test("Tablas faltantes: " . implode(', ', $missing_tables));
            return;
        }
        
        $this->pass_test("Todas las tablas de BD creadas correctamente");
    }
    
    /**
     * Verificar funcionalidad de configuraciones
     */
    private function test_settings_functionality() {
        $this->start_test("Funcionalidad de Configuraciones");
        
        // Verificar que se pueden guardar y recuperar configuraciones
        $test_settings = array(
            'sso_role' => 'host',
            'sso_secret_key' => 'test_key_123',
            'sso_allowed_clients' => 'https://test.com'
        );
        
        update_option('sso_plugin_settings_test', $test_settings);
        $retrieved_settings = get_option('sso_plugin_settings_test');
        
        if ($retrieved_settings !== $test_settings) {
            $this->fail_test("No se pueden guardar/recuperar configuraciones");
            return;
        }
        
        // Limpiar configuración de prueba
        delete_option('sso_plugin_settings_test');
        
        // Verificar que la clase SSO_Settings existe y se puede instanciar
        if (!class_exists('SSO_Settings')) {
            $this->fail_test("Clase SSO_Settings no existe");
            return;
        }
        
        $settings_instance = new SSO_Settings();
        if (!is_object($settings_instance)) {
            $this->fail_test("No se puede instanciar SSO_Settings");
            return;
        }
        
        $this->pass_test("Funcionalidad de configuraciones operativa");
    }
    
    /**
     * Verificar integración con PMS Pro
     */
    private function test_pms_integration() {
        $this->start_test("Integración con PMS Pro");
        
        if (!class_exists('SSO_PMS_Integration')) {
            $this->fail_test("Clase SSO_PMS_Integration no existe");
            return;
        }
        
        $pms_integration = new SSO_PMS_Integration();
        
        // Verificar métodos principales
        $required_methods = array(
            'is_pms_active',
            'get_user_active_plan',
            'get_all_plans',
            'sync_user_roles_from_plan'
        );
        
        $missing_methods = array();
        
        foreach ($required_methods as $method) {
            if (!method_exists($pms_integration, $method)) {
                $missing_methods[] = $method;
            }
        }
        
        if (!empty($missing_methods)) {
            $this->fail_test("Métodos faltantes en SSO_PMS_Integration: " . implode(', ', $missing_methods));
            return;
        }
        
        // Verificar que el método is_pms_active funciona
        $is_active = $pms_integration->is_pms_active();
        if (!is_bool($is_active)) {
            $this->fail_test("Método is_pms_active no retorna boolean");
            return;
        }
        
        $this->pass_test("Integración con PMS Pro configurada correctamente");
    }
    
    /**
     * Verificar endpoints de API
     */
    private function test_api_endpoints() {
        $this->start_test("Endpoints de API REST");
        
        if (!class_exists('SSO_Api')) {
            $this->fail_test("Clase SSO_Api no existe");
            return;
        }
        
        $api_instance = new SSO_Api();
        
        // Verificar que el método register_routes existe
        if (!method_exists($api_instance, 'register_routes')) {
            $this->fail_test("Método register_routes no existe en SSO_Api");
            return;
        }
        
        // Simular registro de rutas
        try {
            $api_instance->register_routes();
        } catch (Exception $e) {
            $this->fail_test("Error al registrar rutas de API: " . $e->getMessage());
            return;
        }
        
        // Verificar que los endpoints principales existen
        $rest_server = rest_get_server();
        $routes = $rest_server->get_routes();
        
        $expected_routes = array(
            '/sso/v1/auth',
            '/sso/v1/status',
            '/sso/v1/logout'
        );
        
        $missing_routes = array();
        
        foreach ($expected_routes as $route) {
            if (!isset($routes[$route])) {
                $missing_routes[] = $route;
            }
        }
        
        if (!empty($missing_routes)) {
            $this->fail_test("Rutas de API faltantes: " . implode(', ', $missing_routes));
            return;
        }
        
        $this->pass_test("Endpoints de API REST registrados correctamente");
    }
    
    /**
     * Verificar medidas de seguridad
     */
    private function test_security_measures() {
        $this->start_test("Medidas de Seguridad");
        
        // Verificar que SSO_Helper tiene métodos de encriptación
        if (!class_exists('SSO_Helper')) {
            $this->fail_test("Clase SSO_Helper no existe");
            return;
        }
        
        $security_methods = array(
            'sso_encrypt',
            'sso_decrypt',
            'normalize_url',
            'get_client_ip'
        );
        
        $missing_methods = array();
        
        foreach ($security_methods as $method) {
            if (!method_exists('SSO_Helper', $method)) {
                $missing_methods[] = $method;
            }
        }
        
        if (!empty($missing_methods)) {
            $this->fail_test("Métodos de seguridad faltantes: " . implode(', ', $missing_methods));
            return;
        }
        
        // Probar encriptación/desencriptación
        $test_string = "test_encryption_123";
        $encrypted = SSO_Helper::sso_encrypt($test_string);
        $decrypted = SSO_Helper::sso_decrypt($encrypted);
        
        if ($decrypted !== $test_string) {
            $this->fail_test("Encriptación/desencriptación no funciona correctamente");
            return;
        }
        
        $this->pass_test("Medidas de seguridad implementadas correctamente");
    }
    
    /**
     * Iniciar una prueba
     */
    private function start_test($test_name) {
        echo "Ejecutando: {$test_name}... ";
    }
    
    /**
     * Marcar prueba como exitosa
     */
    private function pass_test($message) {
        echo "✓ PASÓ - {$message}\n";
        $this->results['passed']++;
        $this->results['tests'][] = array(
            'status' => 'passed',
            'message' => $message
        );
    }
    
    /**
     * Marcar prueba como fallida
     */
    private function fail_test($message) {
        echo "✗ FALLÓ - {$message}\n";
        $this->results['failed']++;
        $this->results['tests'][] = array(
            'status' => 'failed',
            'message' => $message
        );
    }
    
    /**
     * Mostrar resultados finales
     */
    private function display_results() {
        echo "\n=== RESULTADOS DE PRUEBAS ===\n";
        echo "Pruebas exitosas: {$this->results['passed']}\n";
        echo "Pruebas fallidas: {$this->results['failed']}\n";
        echo "Total de pruebas: " . ($this->results['passed'] + $this->results['failed']) . "\n";
        
        if ($this->results['failed'] === 0) {
            echo "\n🎉 ¡Todas las pruebas pasaron! El plugin está funcionando correctamente.\n";
        } else {
            echo "\n⚠️  Algunas pruebas fallaron. Revise los errores anteriores.\n";
        }
    }
}

/**
 * Función para ejecutar las pruebas desde WP-CLI o admin
 */
function sso_run_basic_tests() {
    $tests = new SSO_Basic_Tests();
    return $tests->run_all_tests();
}

/**
 * Comando WP-CLI para ejecutar pruebas
 */
if (defined('WP_CLI') && WP_CLI) {
    WP_CLI::add_command('sso test', 'sso_run_basic_tests');
}

/**
 * Función de admin para ejecutar pruebas (solo para administradores)
 */
function sso_admin_run_tests() {
    if (!current_user_can('manage_options')) {
        wp_die('Permisos insuficientes');
    }
    
    echo '<div class="wrap">';
    echo '<h1>Mi SSO Plugin Enhanced - Pruebas Básicas</h1>';
    echo '<pre>';
    
    sso_run_basic_tests();
    
    echo '</pre>';
    echo '</div>';
}

// Agregar página de pruebas en el admin (solo para desarrollo)
if (defined('WP_DEBUG') && WP_DEBUG) {
    add_action('admin_menu', function() {
        add_submenu_page(
            'tools.php',
            'SSO Tests',
            'SSO Tests',
            'manage_options',
            'sso-tests',
            'sso_admin_run_tests'
        );
    });
}

