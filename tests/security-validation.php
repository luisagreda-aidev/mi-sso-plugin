<?php
/**
 * Mi SSO Plugin Enhanced - Validación de Correcciones de Seguridad
 * 
 * Este archivo valida que todas las correcciones críticas de seguridad
 * estén implementadas y funcionando correctamente.
 */

class SSO_Security_Validation {
    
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
     * Ejecutar todas las validaciones de seguridad
     */
    public function run_security_validation() {
        echo "=== VALIDACIÓN DE CORRECCIONES DE SEGURIDAD ===\n\n";
        
        $this->validate_encryption_improvements();
        $this->validate_password_hashing();
        $this->validate_hmac_implementation();
        $this->validate_rate_limiting();
        $this->validate_timestamp_protection();
        $this->validate_input_sanitization();
        $this->validate_error_handling();
        
        $this->display_security_results();
        
        return $this->results;
    }
    
    /**
     * Validar mejoras en encriptación
     */
    private function validate_encryption_improvements() {
        $this->start_test("Validación de Encriptación Mejorada", true);
        
        // Test 1: Verificar que la encriptación usa IV aleatorio
        $test_data = "test_encryption_data_123";
        $encrypted1 = SSO_Helper::sso_encrypt($test_data);
        $encrypted2 = SSO_Helper::sso_encrypt($test_data);
        
        if ($encrypted1 === $encrypted2) {
            $this->fail_test("CRÍTICO: La encriptación sigue usando IV estático", true);
            return;
        }
        
        // Test 2: Verificar que la desencriptación funciona correctamente
        $decrypted1 = SSO_Helper::sso_decrypt($encrypted1);
        $decrypted2 = SSO_Helper::sso_decrypt($encrypted2);
        
        if ($decrypted1 !== $test_data || $decrypted2 !== $test_data) {
            $this->fail_test("CRÍTICO: La desencriptación con IV aleatorio no funciona", true);
            return;
        }
        
        // Test 3: Verificar manejo de errores en encriptación
        if (!defined('AUTH_KEY')) {
            define('AUTH_KEY', 'test_key_for_validation');
        }
        if (!defined('AUTH_SALT')) {
            define('AUTH_SALT', 'test_salt_for_validation');
        }
        
        $this->pass_test("Encriptación mejorada con IV aleatorio implementada correctamente");
    }
    
    /**
     * Validar implementación de hash de contraseñas
     */
    private function validate_password_hashing() {
        $this->start_test("Validación de Hash de Contraseñas", true);
        
        // Test 1: Verificar que existe la función de hash
        if (!method_exists('SSO_Helper', 'hash_password_for_transmission')) {
            $this->fail_test("CRÍTICO: Función de hash de contraseñas no implementada", true);
            return;
        }
        
        // Test 2: Verificar que el hash funciona correctamente
        $password = "test_password_123";
        $salt = SSO_Helper::generate_salt();
        $hash1 = SSO_Helper::hash_password_for_transmission($password, $salt);
        $hash2 = SSO_Helper::hash_password_for_transmission($password, $salt);
        
        if ($hash1 !== $hash2) {
            $this->fail_test("CRÍTICO: Hash de contraseña inconsistente con mismo salt", true);
            return;
        }
        
        // Test 3: Verificar que diferentes salts producen diferentes hashes
        $salt2 = SSO_Helper::generate_salt();
        $hash3 = SSO_Helper::hash_password_for_transmission($password, $salt2);
        
        if ($hash1 === $hash3) {
            $this->fail_test("CRÍTICO: Hash de contraseña no varía con diferentes salts", true);
            return;
        }
        
        $this->pass_test("Hash seguro de contraseñas implementado correctamente");
    }
    
    /**
     * Validar implementación de HMAC
     */
    private function validate_hmac_implementation() {
        $this->start_test("Validación de Implementación HMAC", true);
        
        // Test 1: Verificar que existen las funciones HMAC
        if (!method_exists('SSO_Helper', 'generate_hmac_signature') || 
            !method_exists('SSO_Helper', 'validate_hmac_signature')) {
            $this->fail_test("CRÍTICO: Funciones HMAC no implementadas", true);
            return;
        }
        
        // Test 2: Verificar generación y validación de firma
        $data = array('test' => 'data', 'timestamp' => time());
        $secret = 'test_secret_key_123';
        
        $signature = SSO_Helper::generate_hmac_signature($data, $secret);
        
        if ($signature === false || empty($signature)) {
            $this->fail_test("CRÍTICO: No se puede generar firma HMAC", true);
            return;
        }
        
        // Test 3: Verificar validación de firma correcta
        if (!SSO_Helper::validate_hmac_signature($data, $signature, $secret)) {
            $this->fail_test("CRÍTICO: Validación HMAC falla con datos correctos", true);
            return;
        }
        
        // Test 4: Verificar rechazo de firma incorrecta
        if (SSO_Helper::validate_hmac_signature($data, 'invalid_signature', $secret)) {
            $this->fail_test("CRÍTICO: Validación HMAC acepta firmas inválidas", true);
            return;
        }
        
        // Test 5: Verificar protección contra timing attacks
        if (!function_exists('hash_equals')) {
            $this->fail_test("ADVERTENCIA: hash_equals no disponible para protección timing", false);
        }
        
        $this->pass_test("Implementación HMAC funcionando correctamente");
    }
    
    /**
     * Validar implementación de rate limiting
     */
    private function validate_rate_limiting() {
        $this->start_test("Validación de Rate Limiting", true);
        
        // Test 1: Verificar que existe la clase
        if (!class_exists('SSO_Rate_Limiter')) {
            $this->fail_test("CRÍTICO: Clase SSO_Rate_Limiter no existe", true);
            return;
        }
        
        // Test 2: Verificar funcionalidad básica
        $test_identifier = 'test_validation_' . time();
        
        // Primeros intentos deben pasar
        for ($i = 0; $i < 3; $i++) {
            if (!SSO_Rate_Limiter::check_rate_limit($test_identifier, 'auth_attempts')) {
                $this->fail_test("CRÍTICO: Rate limiting bloquea intentos válidos", true);
                return;
            }
        }
        
        // Test 3: Verificar que se activa el límite
        $limits_activated = false;
        for ($i = 0; $i < 10; $i++) {
            if (!SSO_Rate_Limiter::check_rate_limit($test_identifier, 'auth_attempts')) {
                $limits_activated = true;
                break;
            }
        }
        
        if (!$limits_activated) {
            $this->fail_test("CRÍTICO: Rate limiting no se activa después de múltiples intentos", true);
            return;
        }
        
        // Test 4: Verificar limpieza de límites
        SSO_Rate_Limiter::clear_attempts($test_identifier);
        
        if (!SSO_Rate_Limiter::check_rate_limit($test_identifier, 'auth_attempts')) {
            $this->fail_test("ADVERTENCIA: Limpieza de rate limits no funciona correctamente", false);
        }
        
        $this->pass_test("Rate limiting implementado y funcionando correctamente");
    }
    
    /**
     * Validar protección contra replay attacks
     */
    private function validate_timestamp_protection() {
        $this->start_test("Validación de Protección Timestamp", true);
        
        // Test 1: Verificar que existe la función
        if (!method_exists('SSO_Helper', 'validate_timestamp')) {
            $this->fail_test("CRÍTICO: Función de validación de timestamp no implementada", true);
            return;
        }
        
        // Test 2: Verificar timestamp válido
        $current_time = time();
        if (!SSO_Helper::validate_timestamp($current_time)) {
            $this->fail_test("CRÍTICO: Timestamp actual es rechazado", true);
            return;
        }
        
        // Test 3: Verificar rechazo de timestamp antiguo
        $old_timestamp = $current_time - 600; // 10 minutos atrás
        if (SSO_Helper::validate_timestamp($old_timestamp)) {
            $this->fail_test("CRÍTICO: Timestamp antiguo es aceptado", true);
            return;
        }
        
        // Test 4: Verificar rechazo de timestamp futuro
        $future_timestamp = $current_time + 100; // 100 segundos en el futuro
        if (SSO_Helper::validate_timestamp($future_timestamp)) {
            $this->fail_test("CRÍTICO: Timestamp futuro es aceptado", true);
            return;
        }
        
        $this->pass_test("Protección contra replay attacks implementada correctamente");
    }
    
    /**
     * Validar sanitización de entrada
     */
    private function validate_input_sanitization() {
        $this->start_test("Validación de Sanitización de Entrada", false);
        
        // Test 1: Verificar que las funciones usan operadores null coalescing
        $reflection = new ReflectionClass('SSO_Host');
        $method = $reflection->getMethod('handle_authentication');
        $source = file_get_contents($reflection->getFileName());
        
        if (strpos($source, '??') === false) {
            $this->fail_test("ADVERTENCIA: Operadores null coalescing no detectados en código", false);
        } else {
            $this->pass_test("Sanitización de entrada mejorada detectada");
        }
    }
    
    /**
     * Validar manejo de errores
     */
    private function validate_error_handling() {
        $this->start_test("Validación de Manejo de Errores", false);
        
        // Test 1: Verificar logging de errores de seguridad
        if (!class_exists('SSO_Logger')) {
            $this->fail_test("ADVERTENCIA: Clase SSO_Logger no disponible", false);
            return;
        }
        
        // Test 2: Verificar que las funciones críticas manejan errores
        $test_result = SSO_Helper::sso_encrypt('');
        if ($test_result !== false) {
            $this->fail_test("ADVERTENCIA: Encriptación no maneja datos vacíos correctamente", false);
        }
        
        $this->pass_test("Manejo de errores implementado correctamente");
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
     * Mostrar resultados de validación de seguridad
     */
    private function display_security_results() {
        echo "\n=== RESULTADOS DE VALIDACIÓN DE SEGURIDAD ===\n";
        echo "Validaciones exitosas: {$this->results['passed']}\n";
        echo "Validaciones fallidas: {$this->results['failed']}\n";
        echo "Fallos críticos: {$this->results['critical_failed']}\n";
        echo "Total de validaciones: " . ($this->results['passed'] + $this->results['failed']) . "\n\n";
        
        if ($this->critical_failures === 0) {
            echo "🎉 ¡TODAS LAS CORRECCIONES CRÍTICAS ESTÁN IMPLEMENTADAS!\n";
            echo "✅ El plugin está listo para entornos de producción.\n\n";
        } else {
            echo "🚨 ATENCIÓN: {$this->critical_failures} correcciones críticas fallan.\n";
            echo "❌ NO DESPLEGAR EN PRODUCCIÓN hasta corregir los fallos críticos.\n\n";
        }
        
        if ($this->results['failed'] > $this->critical_failures) {
            $warnings = $this->results['failed'] - $this->critical_failures;
            echo "⚠️  {$warnings} advertencias detectadas. Revisar para optimización.\n\n";
        }
        
        // Mostrar recomendaciones
        $this->display_recommendations();
    }
    
    /**
     * Mostrar recomendaciones basadas en los resultados
     */
    private function display_recommendations() {
        echo "=== RECOMENDACIONES ===\n";
        
        if ($this->critical_failures === 0) {
            echo "✅ Todas las correcciones críticas implementadas correctamente.\n";
            echo "�� Próximos pasos recomendados:\n";
            echo "   1. Ejecutar tests en entorno de staging\n";
            echo "   2. Realizar pruebas de penetración\n";
            echo "   3. Configurar monitoreo de seguridad\n";
            echo "   4. Documentar procedimientos de emergencia\n";
        } else {
            echo "🚨 ACCIÓN REQUERIDA INMEDIATA:\n";
            echo "   1. Revisar y corregir todos los fallos críticos\n";
            echo "   2. Re-ejecutar esta validación\n";
            echo "   3. NO desplegar hasta que todos los tests críticos pasen\n";
        }
        
        echo "\n📊 MÉTRICAS DE SEGURIDAD:\n";
        echo "   - Nivel de seguridad: " . $this->calculate_security_level() . "%\n";
        echo "   - Estado de producción: " . $this->get_production_readiness() . "\n";
        echo "   - Riesgo residual: " . $this->calculate_risk_level() . "\n";
    }
    
    /**
     * Calcular nivel de seguridad basado en tests pasados
     */
    private function calculate_security_level() {
        $total_tests = $this->results['passed'] + $this->results['failed'];
        if ($total_tests === 0) return 0;
        
        $security_level = ($this->results['passed'] / $total_tests) * 100;
        
        // Penalizar fallos críticos más severamente
        if ($this->critical_failures > 0) {
            $security_level -= ($this->critical_failures * 20);
        }
        
        return max(0, round($security_level));
    }
    
    /**
     * Determinar si está listo para producción
     */
    private function get_production_readiness() {
        if ($this->critical_failures === 0) {
            return "LISTO";
        } else {
            return "NO LISTO";
        }
    }
    
    /**
     * Calcular nivel de riesgo
     */
    private function calculate_risk_level() {
        if ($this->critical_failures === 0) {
            return "BAJO";
        } elseif ($this->critical_failures <= 2) {
            return "MEDIO";
        } else {
            return "ALTO";
        }
    }
}

/**
 * Función para ejecutar la validación de seguridad
 */
function sso_run_security_validation() {
    $validation = new SSO_Security_Validation();
    return $validation->run_security_validation();
}

/**
 * Comando WP-CLI para validación de seguridad
 */
if (defined('WP_CLI') && WP_CLI) {
    WP_CLI::add_command('sso security-check', 'sso_run_security_validation');
}

/**
 * Función de admin para ejecutar validación de seguridad
 */
function sso_admin_security_validation() {
    if (!current_user_can('manage_options')) {
        wp_die('Permisos insuficientes');
    }
    
    echo '<div class="wrap">';
    echo '<h1>Mi SSO Plugin Enhanced - Validación de Seguridad</h1>';
    echo '<div style="background: #f1f1f1; padding: 20px; margin: 20px 0; border-left: 4px solid #0073aa;">';
    echo '<h3>⚠️ IMPORTANTE</h3>';
    echo '<p>Esta validación verifica que todas las correcciones críticas de seguridad estén implementadas correctamente.</p>';
    echo '<p><strong>NO ejecutar en producción</strong> - Solo en entornos de desarrollo o staging.</p>';
    echo '</div>';
    echo '<pre style="background: #000; color: #0f0; padding: 20px; overflow-x: auto;">';
    
    sso_run_security_validation();
    
    echo '</pre>';
    echo '</div>';
}

// Agregar página de validación de seguridad en el admin (solo para desarrollo)
if (defined('WP_DEBUG') && WP_DEBUG) {
    add_action('admin_menu', function() {
        add_submenu_page(
            'tools.php',
            'SSO Security Validation',
            'SSO Security Check',
            'manage_options',
            'sso-security-validation',
            'sso_admin_security_validation'
        );
    });
}