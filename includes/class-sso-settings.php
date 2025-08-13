<?php

class SSO_Settings {

    public function __construct() {
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'settings_init'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_scripts'));
        add_action('wp_ajax_sso_test_connection', array($this, 'ajax_test_connection'));
        add_action('wp_ajax_sso_sync_plans', array($this, 'ajax_sync_plans'));
        add_action('wp_ajax_sso_view_logs', array($this, 'ajax_view_logs'));
        add_action('wp_ajax_sso_get_secret_key', array($this, 'ajax_get_secret_key'));
        add_action('wp_ajax_sso_generate_secure_key', array($this, 'ajax_generate_secure_key'));
    }

    public function add_admin_menu() {
        add_options_page(
            'Mi SSO Plugin Enhanced',
            'SSO Enhanced',
            'manage_options',
            'sso-plugin-settings',
            array($this, 'options_page')
        );
    }

    public function settings_init() {
        register_setting('sso_plugin_settings_group', 'sso_plugin_settings', array($this, 'sanitize_settings'));

        // Sección General
        add_settings_section(
            'sso_general_section',
            'Configuración General',
            array($this, 'general_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_role',
            'Rol del Sitio',
            array($this, 'sso_role_render'),
            'sso_plugin_settings',
            'sso_general_section'
        );

        add_settings_field(
            'sso_secret_key',
            'Clave Secreta',
            array($this, 'sso_secret_key_render'),
            'sso_plugin_settings',
            'sso_general_section'
        );

        // Sección Host
        add_settings_section(
            'sso_host_section',
            'Configuración del Host',
            array($this, 'host_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_allowed_clients',
            'Clientes Autorizados',
            array($this, 'sso_allowed_clients_render'),
            'sso_plugin_settings',
            'sso_host_section'
        );

        add_settings_field(
            'sso_allowed_roles',
            'Roles Permitidos para SSO',
            array($this, 'sso_allowed_roles_render'),
            'sso_plugin_settings',
            'sso_host_section'
        );

        // Sección Cliente
        add_settings_section(
            'sso_client_section',
            'Configuración del Cliente',
            array($this, 'client_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_host_url',
            'URL del Host',
            array($this, 'sso_host_url_render'),
            'sso_plugin_settings',
            'sso_client_section'
        );

        add_settings_field(
            'sso_preserve_admin_roles',
            'Preservar Roles de Administrador',
            array($this, 'sso_preserve_admin_roles_render'),
            'sso_plugin_settings',
            'sso_client_section'
        );

        // Nueva sección para Planes de Servicio
        add_settings_section(
            'sso_plans_section',
            'Gestión de Planes de Servicio',
            array($this, 'plans_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_pms_integration_status',
            'Estado de Integración PMS Pro',
            array($this, 'sso_pms_integration_status_render'),
            'sso_plugin_settings',
            'sso_plans_section'
        );

        add_settings_field(
            'sso_plan_sync_mode',
            'Modo de Sincronización de Planes',
            array($this, 'sso_plan_sync_mode_render'),
            'sso_plugin_settings',
            'sso_plans_section'
        );

        add_settings_field(
            'sso_default_plan_behavior',
            'Comportamiento para Usuarios sin Plan',
            array($this, 'sso_default_plan_behavior_render'),
            'sso_plugin_settings',
            'sso_plans_section'
        );

        // Sección de Logs y Monitoreo
        add_settings_section(
            'sso_monitoring_section',
            'Logs y Monitoreo',
            array($this, 'monitoring_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_enable_logging',
            'Habilitar Logs',
            array($this, 'sso_enable_logging_render'),
            'sso_plugin_settings',
            'sso_monitoring_section'
        );

        add_settings_field(
            'sso_log_retention_days',
            'Días de Retención de Logs',
            array($this, 'sso_log_retention_days_render'),
            'sso_plugin_settings',
            'sso_monitoring_section'
        );

        // Sección SLO (Single Log-Out)
        add_settings_section(
            'sso_slo_section',
            'Single Log-Out (SLO)',
            array($this, 'slo_section_callback'),
            'sso_plugin_settings'
        );

        add_settings_field(
            'sso_slo_enabled',
            'Habilitar SLO',
            array($this, 'sso_slo_enabled_render'),
            'sso_plugin_settings',
            'sso_slo_section'
        );
    }

    public function sanitize_settings($input) {
        $sanitized = array();

        // Sanitizar configuraciones generales
        $sanitized['sso_role'] = isset($input['sso_role']) ? sanitize_key($input['sso_role']) : '';
        
        // CORRECCIÓN: Validación mejorada de clave secreta con verificación de caracteres especiales
        if (isset($input['sso_secret_key']) && !empty($input['sso_secret_key'])) {
            $secret_key = sanitize_text_field($input['sso_secret_key']);
            
            // Validar longitud mínima de clave secreta
            if (strlen($secret_key) < 32) {
                add_settings_error(
                    'sso_plugin_settings',
                    'sso_secret_key_length',
                    'La clave secreta debe tener al menos 32 caracteres para garantizar la seguridad.',
                    'error'
                );
                // Mantener la clave anterior si la nueva es inválida
                $old_settings = get_option('sso_plugin_settings', array());
                $sanitized['sso_secret_key'] = isset($old_settings['sso_secret_key']) ? $old_settings['sso_secret_key'] : '';
            } else {
                // Validar complejidad de la clave (al menos una mayúscula, una minúscula, un número)
                if (!preg_match('/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).+$/', $secret_key)) {
                    add_settings_error(
                        'sso_plugin_settings',
                        'sso_secret_key_complexity',
                        'La clave secreta debe contener al menos una mayúscula, una minúscula y un número para mayor seguridad.',
                        'warning'
                    );
                }
                
                $sanitized['sso_secret_key'] = SSO_Helper::sso_encrypt($secret_key);
                add_settings_error(
                    'sso_plugin_settings',
                    'sso_secret_key_updated',
                    'Clave secreta actualizada correctamente. Asegúrese de copiar esta clave a todos los sitios SSO.',
                    'updated'
                );
            }
        } else {
            $old_settings = get_option('sso_plugin_settings', array());
            $sanitized['sso_secret_key'] = isset($old_settings['sso_secret_key']) ? $old_settings['sso_secret_key'] : '';
        }

        // Sanitizar configuraciones del Host
        $sanitized['sso_allowed_clients'] = isset($input['sso_allowed_clients']) ? sanitize_textarea_field($input['sso_allowed_clients']) : '';
        $sanitized['sso_allowed_roles'] = isset($input['sso_allowed_roles']) && is_array($input['sso_allowed_roles']) ? 
            array_map('sanitize_key', $input['sso_allowed_roles']) : array('subscriber', 'contributor', 'author', 'editor', 'administrator');

        // Sanitizar configuraciones del Cliente
        $sanitized['sso_host_url'] = isset($input['sso_host_url']) ? esc_url_raw($input['sso_host_url']) : '';
        $sanitized['sso_preserve_admin_roles'] = isset($input['sso_preserve_admin_roles']) ? (bool) $input['sso_preserve_admin_roles'] : true;

        // Sanitizar configuraciones de planes
        $sanitized['sso_plan_sync_mode'] = isset($input['sso_plan_sync_mode']) ? sanitize_key($input['sso_plan_sync_mode']) : 'login_only';
        $sanitized['sso_default_plan_behavior'] = isset($input['sso_default_plan_behavior']) ? sanitize_key($input['sso_default_plan_behavior']) : 'subscriber_role';

        // Sanitizar configuraciones de logs
        $sanitized['sso_enable_logging'] = isset($input['sso_enable_logging']) ? (bool) $input['sso_enable_logging'] : true;
        $sanitized['sso_log_retention_days'] = isset($input['sso_log_retention_days']) ? absint($input['sso_log_retention_days']) : 30;

        // Sanitizar configuraciones de SLO
        $sanitized['sso_slo_enabled'] = isset($input['sso_slo_enabled']) ? (bool) $input['sso_slo_enabled'] : false;

        return $sanitized;
    }

    // Callbacks de secciones
    public function general_section_callback() {
        echo '<p>Configuración básica del plugin SSO Enhanced.</p>';
    }

    public function host_section_callback() {
        echo '<p>Configuraciones específicas para sitios que actúan como Host de autenticación.</p>';
    }

    public function client_section_callback() {
        echo '<p>Configuraciones específicas para sitios Cliente que se conectan al Host.</p>';
    }

    public function plans_section_callback() {
        echo '<p>Configuraciones para la gestión de planes de servicio y la integración con Paid Member Subscriptions Pro.</p>';
    }

    public function monitoring_section_callback() {
        echo '<p>Configuraciones para logs y monitoreo del sistema SSO.</p>';
    }

    public function slo_section_callback() {
        echo '<p>Configuraciones para Single Log-Out (cerrar sesión en todos los sitios).</p>';
    }

    // Renders de campos existentes (simplificados)
    public function sso_role_render() {
        $options = get_option('sso_plugin_settings');
        $role = isset($options['sso_role']) ? $options['sso_role'] : '';
        ?>
        <select name='sso_plugin_settings[sso_role]' id='sso_role'>
            <option value='' <?php selected($role, ''); ?>>Seleccionar rol...</option>
            <option value='host' <?php selected($role, 'host'); ?>>Host (Servidor de Autenticación)</option>
            <option value='client' <?php selected($role, 'client'); ?>>Cliente</option>
        </select>
        <p class="description">Define si este sitio actúa como Host de autenticación o como Cliente.</p>
        <?php
    }

    public function sso_secret_key_render() {
        $options = get_option('sso_plugin_settings');
        $has_key = !empty($options['sso_secret_key']);
        ?>
        <div class="sso-secret-key-container">
            <input type='password' name='sso_plugin_settings[sso_secret_key]' 
                   id="sso_secret_key_input"
                   placeholder='Ingrese la clave secreta compartida' 
                   style='width: 300px;'
                   <?php echo $has_key ? 'value="•���••••••••••••••••••••••••••••••"' : ''; ?>>
            
            <button type="button" id="generate_secret_key" class="button">Generar Nueva Clave</button>
            
            <?php if ($has_key): ?>
                <button type="button" id="show_secret_key" class="button">Mostrar Clave</button>
                <button type="button" id="copy_secret_key" class="button" style="display:none;">Copiar Clave</button>
            <?php endif; ?>
            
            <p class="description">
                Clave secreta compartida entre Host y Clientes. <strong>Debe ser la misma en todos los sitios.</strong>
                <?php if ($has_key): ?>
                    <br><span style="color: green;">✓ Clave configurada</span>
                <?php else: ?>
                    <br><span style="color: red;">⚠ No hay clave configurada</span>
                <?php endif; ?>
            </p>
            
            <?php if ($has_key): ?>
                <div id="secret_key_display" style="display:none; margin-top: 10px;">
                    <label>Clave actual (para copiar a otros sitios):</label>
                    <textarea id="secret_key_value" readonly style="width: 100%; height: 60px; font-family: monospace; font-size: 12px;"></textarea>
                </div>
            <?php endif; ?>
        </div>
        <?php
    }

    public function sso_allowed_clients_render() {
        $options = get_option('sso_plugin_settings');
        $allowed_clients = isset($options['sso_allowed_clients']) ? $options['sso_allowed_clients'] : '';
        ?>
        <textarea name='sso_plugin_settings[sso_allowed_clients]' rows='5' cols='50' placeholder='https://cliente1.com&#10;https://cliente2.com'><?php echo esc_textarea($allowed_clients); ?></textarea>
        <p class="description">URLs de los sitios Cliente autorizados (una por línea). Solo visible si el rol es Host.</p>
        <?php
    }

    public function sso_allowed_roles_render() {
        $options = get_option('sso_plugin_settings');
        $allowed_roles = isset($options['sso_allowed_roles']) ? $options['sso_allowed_roles'] : array('subscriber', 'contributor', 'author', 'editor', 'administrator');
        
        $all_roles = wp_roles()->get_names();
        ?>
        <fieldset>
            <?php foreach ($all_roles as $role_key => $role_name): ?>
                <label>
                    <input type="checkbox" name="sso_plugin_settings[sso_allowed_roles][]" value="<?php echo esc_attr($role_key); ?>" 
                           <?php checked(in_array($role_key, $allowed_roles)); ?>>
                    <?php echo esc_html($role_name); ?>
                </label><br>
            <?php endforeach; ?>
        </fieldset>
        <p class="description">Roles de usuario que pueden utilizar SSO.</p>
        <?php
    }

    public function sso_host_url_render() {
        $options = get_option('sso_plugin_settings');
        $host_url = isset($options['sso_host_url']) ? $options['sso_host_url'] : '';
        ?>
        <input type='url' name='sso_plugin_settings[sso_host_url]' value='<?php echo esc_attr($host_url); ?>' style='width: 400px;' placeholder='https://host.ejemplo.com'>
        <button type="button" id="test_host_connection" class="button">Probar Conexión</button>
        <p class="description">URL del sitio Host de autenticación. Solo visible si el rol es Cliente.</p>
        <div id="connection_test_result"></div>
        <?php
    }

    public function sso_preserve_admin_roles_render() {
        $options = get_option('sso_plugin_settings');
        $preserve = isset($options['sso_preserve_admin_roles']) ? $options['sso_preserve_admin_roles'] : true;
        ?>
        <label>
            <input type='checkbox' name='sso_plugin_settings[sso_preserve_admin_roles]' value='1' <?php checked($preserve); ?>>
            Preservar roles de administrador y editor durante la sincronización
        </label>
        <p class="description">Evita que los roles de administrador sean eliminados durante la sincronización de planes.</p>
        <?php
    }

    // Nuevos renders para planes de servicio
    public function sso_pms_integration_status_render() {
        $pms_integration = new SSO_PMS_Integration();
        $is_pms_active = $pms_integration->is_pms_active();
        $settings = get_option('sso_plugin_settings');
        $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';
        
        if ($role === 'host') {
            if ($is_pms_active) {
                $plans = $pms_integration->get_all_plans();
                echo '<div class="notice notice-success inline"><p><strong>✓ Paid Member Subscriptions Pro está activo</strong></p></div>';
                echo '<p>Planes disponibles: <strong>' . count($plans) . '</strong></p>';
                echo '<button type="button" id="sync_plans_now" class="button">Sincronizar Planes Ahora</button>';
                
                if (!empty($plans)) {
                    echo '<h4>Planes Detectados:</h4>';
                    echo '<ul>';
                    foreach ($plans as $plan) {
                        echo '<li><strong>' . esc_html($plan['name']) . '</strong> (ID: ' . esc_html($plan['id']) . ') - Roles: ' . implode(', ', $plan['roles']) . '</li>';
                    }
                    echo '</ul>';
                }
            } else {
                echo '<div class="notice notice-warning inline"><p><strong>⚠ Paid Member Subscriptions Pro no está activo</strong></p></div>';
                echo '<p>Para utilizar la funcionalidad completa de gestión de planes, instale y active Paid Member Subscriptions Pro.</p>';
            }
        } else {
            echo '<p>La integración con PMS Pro solo está disponible en sitios configurados como Host.</p>';
        }
    }

    public function sso_plan_sync_mode_render() {
        $options = get_option('sso_plugin_settings');
        $sync_mode = isset($options['sso_plan_sync_mode']) ? $options['sso_plan_sync_mode'] : 'login_only';
        ?>
        <select name='sso_plugin_settings[sso_plan_sync_mode]'>
            <option value='login_only' <?php selected($sync_mode, 'login_only'); ?>>Solo durante el inicio de sesión</option>
            <option value='realtime' <?php selected($sync_mode, 'realtime'); ?>>Tiempo real (webhooks)</option>
            <option value='scheduled' <?php selected($sync_mode, 'scheduled'); ?>>Programado (cada hora)</option>
        </select>
        <p class="description">Cuándo sincronizar los cambios de planes entre Host y Clientes.</p>
        <?php
    }

    public function sso_default_plan_behavior_render() {
        $options = get_option('sso_plugin_settings');
        $behavior = isset($options['sso_default_plan_behavior']) ? $options['sso_default_plan_behavior'] : 'subscriber_role';
        ?>
        <select name='sso_plugin_settings[sso_default_plan_behavior]'>
            <option value='subscriber_role' <?php selected($behavior, 'subscriber_role'); ?>>Asignar rol de suscriptor</option>
            <option value='deny_access' <?php selected($behavior, 'deny_access'); ?>>Denegar acceso SSO</option>
            <option value='guest_role' <?php selected($behavior, 'guest_role'); ?>>Crear rol de invitado</option>
        </select>
        <p class="description">Qué hacer con usuarios que no tienen un plan activo en PMS Pro.</p>
        <?php
    }

    public function sso_enable_logging_render() {
        $options = get_option('sso_plugin_settings');
        $logging = isset($options['sso_enable_logging']) ? $options['sso_enable_logging'] : true;
        ?>
        <label>
            <input type='checkbox' name='sso_plugin_settings[sso_enable_logging]' value='1' <?php checked($logging); ?>>
            Habilitar registro de eventos SSO
        </label>
        <p class="description">Registra eventos de autenticación, sincronización y errores.</p>
        <?php
    }

    public function sso_log_retention_days_render() {
        $options = get_option('sso_plugin_settings');
        $retention = isset($options['sso_log_retention_days']) ? $options['sso_log_retention_days'] : 30;
        ?>
        <input type='number' name='sso_plugin_settings[sso_log_retention_days]' value='<?php echo esc_attr($retention); ?>' min='1' max='365'>
        <p class="description">Número de días para mantener los logs antes de eliminarlos automáticamente.</p>
        <?php
    }

    public function sso_slo_enabled_render() {
        $options = get_option('sso_plugin_settings');
        $slo_enabled = isset($options['sso_slo_enabled']) ? $options['sso_slo_enabled'] : false;
        ?>
        <label>
            <input type='checkbox' name='sso_plugin_settings[sso_slo_enabled]' value='1' <?php checked($slo_enabled); ?>>
            Habilitar Single Log-Out
        </label>
        <p class="description">Permite cerrar sesión en todos los sitios SSO simultáneamente.</p>
        <?php
    }

    public function enqueue_admin_scripts($hook) {
        if ('settings_page_sso-plugin-settings' !== $hook) {
            return;
        }

        wp_enqueue_script('sso-admin-js', MI_SSO_PLUGIN_URL . 'admin/js/sso-admin.js', array('jquery'), MI_SSO_PLUGIN_VERSION, true);
        wp_enqueue_style('sso-admin-css', MI_SSO_PLUGIN_URL . 'admin/css/sso-admin.css', array(), MI_SSO_PLUGIN_VERSION);
        
        wp_localize_script('sso-admin-js', 'sso_ajax', array(
            'ajax_url' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('sso_admin_nonce'),
        ));
    }

    public function ajax_test_connection() {
        check_ajax_referer('sso_admin_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_die('Permisos insuficientes');
        }

        // Utilizar esc_url_raw para sanitizar correctamente la URL del Host
        $host_url = esc_url_raw($_POST['host_url']);
        $secret_key = sanitize_text_field($_POST['secret_key']);

        if (empty($host_url) || empty($secret_key)) {
            wp_send_json_error('URL del Host y clave secreta son requeridos');
        }

        $test_url = trailingslashit($host_url) . 'wp-json/sso/v1/status';
        
        $response = wp_remote_get($test_url, array(
            'body' => array('client_secret' => $secret_key),
            'timeout' => 10,
            'sslverify' => true,
        ));

        if (is_wp_error($response)) {
            wp_send_json_error('Error de conexión: ' . $response->get_error_message());
        }

        $response_code = wp_remote_retrieve_response_code($response);
        $response_body = wp_remote_retrieve_body($response);
        $data = json_decode($response_body, true);

        if ($response_code === 200 && isset($data['status']) && $data['status'] === 'active') {
            wp_send_json_success('Conexión exitosa con el Host SSO. Versión: ' . $data['plugin_version']);
        } else {
            wp_send_json_error('Error en la respuesta del Host: ' . $response_code);
        }
    }

    public function ajax_sync_plans() {
        check_ajax_referer('sso_admin_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_die('Permisos insuficientes');
        }

        $pms_integration = new SSO_PMS_Integration();
        
        if (!$pms_integration->is_pms_active()) {
            wp_send_json_error('Paid Member Subscriptions Pro no está activo');
        }

        $plans = $pms_integration->get_all_plans();
        
        wp_send_json_success(array(
            'message' => 'Sincronización completada',
            'plans_count' => count($plans),
            'plans' => $plans
        ));
    }

    public function ajax_view_logs() {
        check_ajax_referer('sso_admin_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_die('Permisos insuficientes');
        }

        global $wpdb;
        $auth_logs_table = $wpdb->prefix . 'sso_auth_logs';
        $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';

        $auth_logs = $wpdb->get_results("SELECT * FROM {$auth_logs_table} ORDER BY timestamp DESC LIMIT 50");
        $sync_logs = $wpdb->get_results("SELECT * FROM {$sync_logs_table} ORDER BY sync_timestamp DESC LIMIT 50");

        wp_send_json_success(array(
            'auth_logs' => $auth_logs,
            'sync_logs' => $sync_logs
        ));
    }

    public function ajax_get_secret_key() {
        check_ajax_referer('sso_admin_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_die('Permisos insuficientes');
        }

        $settings = get_option('sso_plugin_settings', array());
        $encrypted_key = isset($settings['sso_secret_key']) ? $settings['sso_secret_key'] : '';
        
        if (empty($encrypted_key)) {
            wp_send_json_error('No hay clave secreta configurada');
        }

        $decrypted_key = SSO_Helper::sso_decrypt($encrypted_key);
        
        if ($decrypted_key === false) {
            wp_send_json_error('Error al descifrar la clave secreta');
        }

        wp_send_json_success(array(
            'secret_key' => $decrypted_key
        ));
    }

    public function ajax_generate_secure_key() {
        check_ajax_referer('sso_admin_nonce', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_die('Permisos insuficientes');
        }

        // Utilizar el generador de claves seguras de la clase de seguridad
        $secure_key = SSO_Security::generate_secure_key(48);

        if (empty($secure_key)) {
            wp_send_json_error('No se pudo generar una clave segura.');
        }

        wp_send_json_success(array(
            'secure_key' => $secure_key
        ));
    }

    public function options_page() {
        ?>
        <div class="wrap">
            <h1>Mi SSO Plugin Enhanced - Configuración</h1>
            
            <?php settings_errors(); ?>
            
            <form action='options.php' method='post'>
                <?php
                settings_fields('sso_plugin_settings_group');
                do_settings_sections('sso_plugin_settings');
                submit_button();
                ?>
            </form>
            
            <div id="sso-logs-section" style="margin-top: 30px;">
                <h2>Logs del Sistema</h2>
                <button type="button" id="view_logs" class="button">Ver Logs Recientes</button>
                <div id="logs_display" style="margin-top: 15px;"></div>
            </div>
        </div>
        <?php
    }
}

