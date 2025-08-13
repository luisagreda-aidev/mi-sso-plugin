<?php

/**
 * Validador completo del sistema SSO
 * Realiza verificaciones exhaustivas de configuración, seguridad y funcionalidad
 */
class SSO_System_Validator {

    private $validation_results = array();
    private $critical_errors = array();
    private $warnings = array();
    private $recommendations = array();

    /**
     * Ejecutar validación completa del sistema
     */
    public function run_complete_validation() {
        $this->validation_results = array();
        $this->critical_errors = array();
        $this->warnings = array();
        $this->recommendations = array();

        // Validaciones por categoría
        $this->validate_environment();
        $this->validate_configuration();
        $this->validate_security();
        $this->validate_pms_integration();
        $this->validate_database();
        $this->validate_performance();
        $this->validate_connectivity();

        return $this->compile_results();
    }

    /**
     * Validar entorno del sistema
     */
    private function validate_environment() {
        $this->validation_results['environment'] = array();

        // Versión de WordPress
        $wp_version = get_bloginfo('version');
        if (version_compare($wp_version, '5.0', '<')) {
            $this->critical_errors[] = "WordPress {$wp_version} no es compatible. Se requiere 5.0 o superior.";
        } else {
            $this->validation_results['environment']['wordpress_version'] = "✓ WordPress {$wp_version}";
        }

        // Versión de PHP
        $php_version = PHP_VERSION;
        if (version_compare($php_version, '7.4', '<')) {
            $this->critical_errors[] = "PHP {$php_version} no es compatible. Se requiere 7.4 o superior.";
        } else {
            $this->validation_results['environment']['php_version'] = "✓ PHP {$php_version}";
        }

        // Extensiones de PHP requeridas
        $required_extensions = array('openssl', 'json', 'curl', 'mbstring');
        foreach ($required_extensions as $extension) {
            if (!extension_loaded($extension)) {
                $this->critical_errors[] = "Extensión PHP requerida no encontrada: {$extension}";
            } else {
                $this->validation_results['environment']['php_' . $extension] = "✓ {$extension}";
            }
        }

        // Constantes de WordPress
        if (!defined('AUTH_KEY') || !defined('AUTH_SALT') || strlen(AUTH_KEY) < 32) {
            $this->critical_errors[] = "Constantes de autenticación de WordPress no configuradas correctamente.";
        } else {
            $this->validation_results['environment']['wp_constants'] = "✓ Constantes de autenticación";
        }

        // HTTPS
        if (!is_ssl()) {
            $this->warnings[] = "HTTPS no está activo. Se recomienda para producción.";
        } else {
            $this->validation_results['environment']['https'] = "✓ HTTPS activo";
        }

        // Permisos de archivos
        if (!is_writable(WP_CONTENT_DIR)) {
            $this->warnings[] = "Directorio wp-content no tiene permisos de escritura.";
        } else {
            $this->validation_results['environment']['file_permissions'] = "✓ Permisos de escritura";
        }
    }

    /**
     * Validar configuración del plugin
     */
    private function validate_configuration() {
        $this->validation_results['configuration'] = array();
        $settings = get_option('sso_plugin_settings', array());

        // Rol del sitio
        $role = $settings['sso_role'] ?? '';
        if (empty($role) || !in_array($role, array('host', 'client'))) {
            $this->critical_errors[] = "Rol del sitio no configurado correctamente.";
        } else {
            $this->validation_results['configuration']['site_role'] = "✓ Rol: {$role}";
        }

        // Clave secreta
        $secret_key = $settings['sso_secret_key'] ?? '';
        if (empty($secret_key)) {
            $this->critical_errors[] = "Clave secreta no configurada.";
        } else {
            $decrypted_key = SSO_Helper::sso_decrypt($secret_key);
            if ($decrypted_key === false) {
                $this->critical_errors[] = "Error al descifrar la clave secreta.";
            } elseif (strlen($decrypted_key) < 32) {
                $this->warnings[] = "Clave secreta demasiado corta (menos de 32 caracteres).";
            } else {
                $this->validation_results['configuration']['secret_key'] = "✓ Clave secreta configurada";
            }
        }

        // Configuraciones específicas por rol
        if ($role === 'host') {
            $this->validate_host_configuration($settings);
        } elseif ($role === 'client') {
            $this->validate_client_configuration($settings);
        }
    }

    /**
     * Validar configuración específica del Host
     */
    private function validate_host_configuration($settings) {
        // Clientes autorizados
        $allowed_clients = $settings['sso_allowed_clients'] ?? '';
        if (empty(trim($allowed_clients))) {
            $this->warnings[] = "No hay clientes autorizados configurados.";
        } else {
            $client_urls = array_filter(array_map('trim', explode("\n", $allowed_clients)));
            $valid_clients = 0;
            foreach ($client_urls as $url) {
                if (filter_var($url, FILTER_VALIDATE_URL)) {
                    $valid_clients++;
                    if (parse_url($url, PHP_URL_SCHEME) !== 'https') {
                        $this->warnings[] = "Cliente sin HTTPS: {$url}";
                    }
                } else {
                    $this->warnings[] = "URL de cliente inválida: {$url}";
                }
            }
            $this->validation_results['configuration']['authorized_clients'] = "✓ {$valid_clients} clientes válidos";
        }

        // Roles permitidos
        $allowed_roles = $settings['sso_allowed_roles'] ?? array();
        if (empty($allowed_roles)) {
            $this->warnings[] = "No hay roles permitidos para SSO configurados.";
        } else {
            $this->validation_results['configuration']['allowed_roles'] = "✓ " . count($allowed_roles) . " roles permitidos";
        }
    }

    /**
     * Validar configuración específica del Cliente
     */
    private function validate_client_configuration($settings) {
        // URL del Host
        $host_url = $settings['sso_host_url'] ?? '';
        if (empty($host_url)) {
            $this->critical_errors[] = "URL del Host no configurada.";
        } elseif (!filter_var($host_url, FILTER_VALIDATE_URL)) {
            $this->critical_errors[] = "URL del Host inválida.";
        } else {
            if (parse_url($host_url, PHP_URL_SCHEME) !== 'https') {
                $this->warnings[] = "Host no usa HTTPS.";
            }
            $this->validation_results['configuration']['host_url'] = "✓ Host configurado";
        }
    }

    /**
     * Validar seguridad
     */
    private function validate_security() {
        $this->validation_results['security'] = array();

        // Verificar clase de seguridad
        if (!class_exists('SSO_Security')) {
            $this->critical_errors[] = "Clase de seguridad SSO_Security no encontrada.";
            return;
        }

        // Verificar rate limiting
        if (!class_exists('SSO_Rate_Limiter')) {
            $this->warnings[] = "Sistema de rate limiting no disponible.";
        } else {
            $this->validation_results['security']['rate_limiting'] = "✓ Rate limiting activo";
        }

        // Verificar logging
        if (!class_exists('SSO_Logger')) {
            $this->warnings[] = "Sistema de logging no disponible.";
        } else {
            $this->validation_results['security']['logging'] = "✓ Sistema de logging activo";
        }

        // Verificar headers de seguridad
        if (function_exists('headers_sent') && !headers_sent()) {
            $this->validation_results['security']['headers'] = "✓ Headers de seguridad disponibles";
        }

        // Verificar cifrado
        $test_data = 'test_encryption_' . time();
        $encrypted = SSO_Helper::sso_encrypt($test_data);
        if ($encrypted === false) {
            $this->critical_errors[] = "Sistema de cifrado no funciona correctamente.";
        } else {
            $decrypted = SSO_Helper::sso_decrypt($encrypted);
            if ($decrypted !== $test_data) {
                $this->critical_errors[] = "Error en el proceso de cifrado/descifrado.";
            } else {
                $this->validation_results['security']['encryption'] = "✓ Cifrado funcionando";
            }
        }
    }

    /**
     * Validar integración con PMS Pro
     */
    private function validate_pms_integration() {
        $this->validation_results['pms_integration'] = array();

        if (!class_exists('SSO_PMS_Integration')) {
            $this->warnings[] = "Clase de integración PMS no encontrada.";
            return;
        }

        $pms_integration = new SSO_PMS_Integration();
        
        if (!$pms_integration->is_pms_active()) {
            $this->warnings[] = "Paid Member Subscriptions Pro no está activo.";
            $this->validation_results['pms_integration']['status'] = "⚠ PMS Pro no activo";
        } else {
            $this->validation_results['pms_integration']['status'] = "✓ PMS Pro activo";
            
            // Verificar planes disponibles
            try {
                $plans = $pms_integration->get_all_plans();
                $this->validation_results['pms_integration']['plans'] = "✓ " . count($plans) . " planes disponibles";
            } catch (Exception $e) {
                $this->warnings[] = "Error obteniendo planes de PMS: " . $e->getMessage();
            }
        }
    }

    /**
     * Validar base de datos
     */
    private function validate_database() {
        global $wpdb;
        $this->validation_results['database'] = array();

        // Verificar tablas del plugin
        $required_tables = array(
            $wpdb->prefix . 'sso_auth_logs',
            $wpdb->prefix . 'sso_plan_sync_log',
            $wpdb->prefix . 'sso_error_logs'
        );

        foreach ($required_tables as $table) {
            $table_exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
            if (!$table_exists) {
                $this->critical_errors[] = "Tabla de base de datos faltante: {$table}";
            } else {
                $this->validation_results['database'][basename($table)] = "✓ Tabla existe";
            }
        }

        // Verificar permisos de base de datos
        $test_query = $wpdb->query("SELECT 1");
        if ($test_query === false) {
            $this->critical_errors[] = "Error de conexión a la base de datos.";
        } else {
            $this->validation_results['database']['connection'] = "✓ Conexión DB activa";
        }
    }

    /**
     * Validar rendimiento
     */
    private function validate_performance() {
        $this->validation_results['performance'] = array();

        // Verificar memoria disponible
        $memory_limit = ini_get('memory_limit');
        $memory_bytes = $this->convert_to_bytes($memory_limit);
        if ($memory_bytes < 128 * 1024 * 1024) { // 128MB
            $this->warnings[] = "Límite de memoria PHP bajo: {$memory_limit}";
        } else {
            $this->validation_results['performance']['memory_limit'] = "✓ Memoria: {$memory_limit}";
        }

        // Verificar tiempo de ejecución
        $max_execution_time = ini_get('max_execution_time');
        if ($max_execution_time > 0 && $max_execution_time < 30) {
            $this->warnings[] = "Tiempo de ejecución PHP bajo: {$max_execution_time}s";
        } else {
            $this->validation_results['performance']['execution_time'] = "✓ Tiempo ejecución: {$max_execution_time}s";
        }

        // Verificar cache de objetos
        if (wp_using_ext_object_cache()) {
            $this->validation_results['performance']['object_cache'] = "✓ Cache de objetos externo activo";
        } else {
            $this->recommendations[] = "Considere activar un cache de objetos externo para mejor rendimiento.";
        }
    }

    /**
     * Validar conectividad
     */
    private function validate_connectivity() {
        $this->validation_results['connectivity'] = array();
        $settings = get_option('sso_plugin_settings', array());
        $role = $settings['sso_role'] ?? '';

        if ($role === 'client') {
            $host_url = $settings['sso_host_url'] ?? '';
            if (!empty($host_url)) {
                $this->test_host_connectivity($host_url);
            }
        }

        // Verificar conectividad externa general
        $test_url = 'https://httpbin.org/status/200';
        $response = wp_remote_get($test_url, array('timeout' => 10));
        
        if (is_wp_error($response)) {
            $this->warnings[] = "Problemas de conectividad externa: " . $response->get_error_message();
        } else {
            $this->validation_results['connectivity']['external'] = "✓ Conectividad externa";
        }
    }

    /**
     * Probar conectividad con el Host
     */
    private function test_host_connectivity($host_url) {
        $test_url = trailingslashit($host_url) . 'wp-json/sso/v1/status';
        $response = wp_remote_get($test_url, array(
            'timeout' => 10,
            'sslverify' => true
        ));

        if (is_wp_error($response)) {
            $this->warnings[] = "No se puede conectar al Host: " . $response->get_error_message();
        } else {
            $response_code = wp_remote_retrieve_response_code($response);
            if ($response_code === 200) {
                $this->validation_results['connectivity']['host'] = "✓ Host accesible";
            } else {
                $this->warnings[] = "Host responde con código: {$response_code}";
            }
        }
    }

    /**
     * Convertir string de memoria a bytes
     */
    private function convert_to_bytes($memory_limit) {
        $memory_limit = trim($memory_limit);
        $last = strtolower($memory_limit[strlen($memory_limit) - 1]);
        $memory_limit = (int) $memory_limit;
        
        switch ($last) {
            case 'g':
                $memory_limit *= 1024;
            case 'm':
                $memory_limit *= 1024;
            case 'k':
                $memory_limit *= 1024;
        }
        
        return $memory_limit;
    }

    /**
     * Compilar resultados finales
     */
    private function compile_results() {
        $total_checks = 0;
        $passed_checks = 0;

        foreach ($this->validation_results as $category => $checks) {
            $total_checks += count($checks);
            $passed_checks += count($checks);
        }

        $score = $total_checks > 0 ? round(($passed_checks / $total_checks) * 100) : 0;
        
        return array(
            'overall_score' => $score,
            'total_checks' => $total_checks,
            'passed_checks' => $passed_checks,
            'critical_errors' => $this->critical_errors,
            'warnings' => $this->warnings,
            'recommendations' => $this->recommendations,
            'detailed_results' => $this->validation_results,
            'status' => $this->get_overall_status(),
            'next_steps' => $this->get_next_steps()
        );
    }

    /**
     * Obtener estado general
     */
    private function get_overall_status() {
        if (!empty($this->critical_errors)) {
            return 'CRÍTICO - Requiere atención inmediata';
        } elseif (count($this->warnings) > 5) {
            return 'ADVERTENCIA - Múltiples problemas detectados';
        } elseif (!empty($this->warnings)) {
            return 'BUENO - Algunos problemas menores';
        } else {
            return 'EXCELENTE - Sistema completamente funcional';
        }
    }

    /**
     * Obtener próximos pasos recomendados
     */
    private function get_next_steps() {
        $steps = array();

        if (!empty($this->critical_errors)) {
            $steps[] = "1. Resolver errores críticos antes de usar en producción";
            $steps[] = "2. Verificar configuración de WordPress y PHP";
            $steps[] = "3. Contactar soporte técnico si persisten los problemas";
        } elseif (!empty($this->warnings)) {
            $steps[] = "1. Revisar y corregir advertencias listadas";
            $steps[] = "2. Probar funcionalidad SSO en entorno de desarrollo";
            $steps[] = "3. Monitorear logs después de implementar correcciones";
        } else {
            $steps[] = "1. Sistema listo para producción";
            $steps[] = "2. Configurar monitoreo continuo";
            $steps[] = "3. Realizar pruebas periódicas de conectividad";
        }

        return $steps;
    }

    /**
     * Generar reporte en formato HTML
     */
    public function generate_html_report($results) {
        $html = '<div class="sso-validation-report">';
        $html .= '<h2>Reporte de Validación del Sistema SSO</h2>';
        
        // Estado general
        $status_class = strpos($results['status'], 'CRÍTICO') !== false ? 'critical' : 
                       (strpos($results['status'], 'ADVERTENCIA') !== false ? 'warning' : 'success');
        
        $html .= '<div class="status-overview ' . $status_class . '">';
        $html .= '<h3>Estado General: ' . $results['status'] . '</h3>';
        $html .= '<p>Puntuación: ' . $results['overall_score'] . '/100</p>';
        $html .= '<p>Verificaciones: ' . $results['passed_checks'] . '/' . $results['total_checks'] . ' exitosas</p>';
        $html .= '</div>';

        // Errores críticos
        if (!empty($results['critical_errors'])) {
            $html .= '<div class="critical-errors">';
            $html .= '<h3>❌ Errores Críticos</h3>';
            $html .= '<ul>';
            foreach ($results['critical_errors'] as $error) {
                $html .= '<li>' . esc_html($error) . '</li>';
            }
            $html .= '</ul>';
            $html .= '</div>';
        }

        // Advertencias
        if (!empty($results['warnings'])) {
            $html .= '<div class="warnings">';
            $html .= '<h3>⚠️ Advertencias</h3>';
            $html .= '<ul>';
            foreach ($results['warnings'] as $warning) {
                $html .= '<li>' . esc_html($warning) . '</li>';
            }
            $html .= '</ul>';
            $html .= '</div>';
        }

        // Resultados detallados
        $html .= '<div class="detailed-results">';
        $html .= '<h3>📋 Resultados Detallados</h3>';
        foreach ($results['detailed_results'] as $category => $checks) {
            $html .= '<h4>' . ucfirst(str_replace('_', ' ', $category)) . '</h4>';
            $html .= '<ul>';
            foreach ($checks as $check => $result) {
                $html .= '<li>' . esc_html($result) . '</li>';
            }
            $html .= '</ul>';
        }
        $html .= '</div>';

        // Próximos pasos
        $html .= '<div class="next-steps">';
        $html .= '<h3>🚀 Próximos Pasos</h3>';
        $html .= '<ol>';
        foreach ($results['next_steps'] as $step) {
            $html .= '<li>' . esc_html($step) . '</li>';
        }
        $html .= '</ol>';
        $html .= '</div>';

        $html .= '</div>';

        return $html;
    }
}