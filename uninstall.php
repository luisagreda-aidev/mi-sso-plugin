<?php
/**
 * Archivo de desinstalación para Mi SSO Plugin Enhanced
 * 
 * Este archivo se ejecuta cuando el plugin es eliminado desde WordPress.
 * Limpia todas las opciones, metadatos y tablas creadas por el plugin.
 */

// Si la desinstalación no fue llamada desde WordPress, salir
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// Verificar permisos
if (!current_user_can('activate_plugins')) {
    return;
}

// Verificar que es el plugin correcto
if (__FILE__ != WP_UNINSTALL_PLUGIN) {
    return;
}

/**
 * Limpiar opciones del plugin
 */
function sso_cleanup_options() {
    // Eliminar configuraciones principales
    delete_option('sso_plugin_settings');
    
    // Eliminar opciones de activación
    delete_option('sso_plugin_activated');
    delete_option('sso_plugin_version');
    
    // Eliminar opciones de cache/temporal
    delete_option('sso_last_cleanup');
    delete_option('sso_stats_cache');
}

/**
 * Limpiar metadatos de usuario
 */
function sso_cleanup_user_meta() {
    global $wpdb;
    
    // Lista de metadatos SSO a eliminar
    $meta_keys = array(
        '_sso_synced_plan_id',
        '_sso_synced_plan_name',
        '_sso_synced_plan_status',
        '_sso_synced_plan_expiration',
        '_sso_last_sync_timestamp',
        '_sso_synced_roles',
        '_sso_synced_capabilities'
    );
    
    foreach ($meta_keys as $meta_key) {
        $wpdb->delete(
            $wpdb->usermeta,
            array('meta_key' => $meta_key),
            array('%s')
        );
    }
}

/**
 * Eliminar tablas personalizadas
 */
function sso_cleanup_tables() {
    global $wpdb;
    
    // Eliminar tabla de logs de autenticación
    $auth_logs_table = $wpdb->prefix . 'sso_auth_logs';
    $wpdb->query("DROP TABLE IF EXISTS {$auth_logs_table}");
    
    // Eliminar tabla de logs de sincronización
    $sync_logs_table = $wpdb->prefix . 'sso_plan_sync_log';
    $wpdb->query("DROP TABLE IF EXISTS {$sync_logs_table}");
}

/**
 * Limpiar roles personalizados creados por el plugin
 */
function sso_cleanup_custom_roles() {
    // Eliminar roles personalizados creados por el plugin
    $custom_roles = array(
        'sso_premium_member',
        'sso_basic_member',
        'sso_guest'
    );
    
    foreach ($custom_roles as $role) {
        if (get_role($role)) {
            remove_role($role);
        }
    }
}

/**
 * Limpiar capacidades personalizadas
 */
function sso_cleanup_custom_capabilities() {
    global $wp_roles;
    
    if (!isset($wp_roles)) {
        $wp_roles = new WP_Roles();
    }
    
    // Lista de capacidades personalizadas del plugin
    $custom_capabilities = array(
        'access_premium_content',
        'view_premium_reports',
        'access_basic_content',
        'access_premium_features',
        'view_reports'
    );
    
    // Eliminar capacidades de todos los roles
    foreach ($wp_roles->roles as $role_name => $role_info) {
        $role = get_role($role_name);
        if ($role) {
            foreach ($custom_capabilities as $capability) {
                $role->remove_cap($capability);
            }
        }
    }
}

/**
 * Limpiar tareas programadas
 */
function sso_cleanup_scheduled_tasks() {
    // Eliminar tareas programadas del plugin
    wp_clear_scheduled_hook('sso_cleanup_logs');
    wp_clear_scheduled_hook('sso_sync_plans');
    wp_clear_scheduled_hook('sso_check_expired_plans');
}

/**
 * Limpiar archivos de cache/logs
 */
function sso_cleanup_files() {
    // Eliminar archivos de log personalizados si existen
    $upload_dir = wp_upload_dir();
    $sso_log_dir = $upload_dir['basedir'] . '/sso-logs/';
    
    if (is_dir($sso_log_dir)) {
        $files = glob($sso_log_dir . '*');
        foreach ($files as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        rmdir($sso_log_dir);
    }
}

/**
 * Función principal de limpieza
 */
function sso_uninstall_cleanup() {
    // Preguntar al usuario si desea mantener los datos (mediante opción)
    $keep_data = get_option('sso_keep_data_on_uninstall', false);
    
    if (!$keep_data) {
        // Limpiar opciones
        sso_cleanup_options();
        
        // Limpiar metadatos de usuario
        sso_cleanup_user_meta();
        
        // Eliminar tablas
        sso_cleanup_tables();
        
        // Limpiar roles y capacidades personalizados
        sso_cleanup_custom_roles();
        sso_cleanup_custom_capabilities();
        
        // Limpiar archivos
        sso_cleanup_files();
    }
    
    // Siempre limpiar tareas programadas
    sso_cleanup_scheduled_tasks();
    
    // Eliminar la opción de mantener datos
    delete_option('sso_keep_data_on_uninstall');
    
    // Log de desinstalación (si el sistema de logs aún está disponible)
    if (function_exists('error_log')) {
        error_log('Mi SSO Plugin Enhanced: Plugin desinstalado completamente');
    }
}

// Ejecutar limpieza solo en sitios individuales o en el sitio principal de multisite
if (!is_multisite() || is_main_site()) {
    sso_uninstall_cleanup();
}

// En caso de multisite, limpiar en todos los sitios
if (is_multisite()) {
    global $wpdb;
    
    $blog_ids = $wpdb->get_col("SELECT blog_id FROM $wpdb->blogs");
    $original_blog_id = get_current_blog_id();
    
    foreach ($blog_ids as $blog_id) {
        switch_to_blog($blog_id);
        sso_uninstall_cleanup();
    }
    
    switch_to_blog($original_blog_id);
    
    // Limpiar opciones de red si existen
    delete_site_option('sso_network_settings');
    delete_site_option('sso_network_activated');
}

/**
 * Nota: Este archivo elimina TODOS los datos del plugin.
 * Si desea conservar algunos datos (como logs o configuraciones),
 * modifique las funciones anteriores según sus necesidades.
 * 
 * Para conservar datos durante la desinstalación, puede crear
 * una opción 'sso_keep_data_on_uninstall' antes de desinstalar.
 */

