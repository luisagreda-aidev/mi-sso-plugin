<?php
/**
 * Plugin Name:       Mi SSO Plugin Enhanced
 * Plugin URI:        https://11-11studios.tech
 * Description:       Plugin de Single Sign-On mejorado para unificar la autenticación entre múltiples sitios WordPress con gestión avanzada de planes de servicio inter-plataforma.
 * Version:           2.0.5
 * Author:            Luis Agreda
 * Author URI:        https://11-11studios.tech
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       mi-sso-plugin
 * Domain Path:       /languages
 * Requires at least: 5.0
 * Tested up to:      6.7
 * Requires PHP:      7.4
 */

// Si este archivo es llamado directamente, abortar.
if ( ! defined( 'WPINC' ) ) {
	die;
}

// Definir constantes del plugin
define( 'MI_SSO_PLUGIN_VERSION', '2.0.5' );
define( 'MI_SSO_PLUGIN_PATH', plugin_dir_path( __FILE__ ) );
define( 'MI_SSO_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

// Cargar el núcleo del plugin
require_once MI_SSO_PLUGIN_PATH . 'includes/class-sso-core.php';

// Registrar hook de activación para crear las tablas necesarias
register_activation_hook(__FILE__, 'mi_sso_activate');

function mi_sso_activate() {
    global $wpdb;
    
    // Crear tabla de logs de autenticación
    $table_name = $wpdb->prefix . 'sso_auth_logs';
    $charset_collate = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE $table_name (
        id mediumint(9) NOT NULL AUTO_INCREMENT,
        user_id bigint(20) NOT NULL,
        user_login varchar(60) NOT NULL,
        client_url varchar(255) NOT NULL,
        timestamp datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
        ip_address varchar(100) NOT NULL,
        user_agent text NOT NULL,
        plan_id varchar(100) DEFAULT '' NOT NULL,
        plan_name varchar(255) DEFAULT '' NOT NULL,
        PRIMARY KEY  (id),
        KEY user_id (user_id),
        KEY timestamp (timestamp)
    ) $charset_collate;";

    require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
    dbDelta($sql);
    
    // Crear tabla de sincronización de planes (opcional, para tracking)
    $sync_table_name = $wpdb->prefix . 'sso_plan_sync_log';
    
    $sync_sql = "CREATE TABLE $sync_table_name (
        id mediumint(9) NOT NULL AUTO_INCREMENT,
        user_id bigint(20) NOT NULL,
        client_url varchar(255) NOT NULL,
        plan_id varchar(100) NOT NULL,
        plan_name varchar(255) NOT NULL,
        roles_synced text NOT NULL,
        capabilities_synced text NOT NULL,
        sync_timestamp datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
        sync_status varchar(20) DEFAULT 'success' NOT NULL,
        error_message text DEFAULT '' NOT NULL,
        PRIMARY KEY  (id),
        KEY user_id (user_id),
        KEY sync_timestamp (sync_timestamp)
    ) $charset_collate;";
    
    dbDelta($sync_sql);
    
    // Crear tabla de logs de error
    $error_logs_table_name = $wpdb->prefix . 'sso_error_logs';
    
    $error_logs_sql = "CREATE TABLE $error_logs_table_name (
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
    
    dbDelta($error_logs_sql);
    
    // Crear roles personalizados por defecto si no existen
    mi_sso_create_default_roles();
}

/**
 * Crear roles personalizados por defecto para el SSO
 */
function mi_sso_create_default_roles() {
    // Rol para miembros premium
    if (!get_role('sso_premium_member')) {
        add_role(
            'sso_premium_member',
            'Miembro Premium SSO',
            array(
                'read' => true,
                'edit_posts' => false,
                'delete_posts' => false,
                'publish_posts' => false,
                'upload_files' => true,
                'access_premium_content' => true,
                'view_premium_reports' => true,
            )
        );
    }
    
    // Rol para miembros básicos
    if (!get_role('sso_basic_member')) {
        add_role(
            'sso_basic_member',
            'Miembro Básico SSO',
            array(
                'read' => true,
                'edit_posts' => false,
                'delete_posts' => false,
                'publish_posts' => false,
                'upload_files' => false,
                'access_basic_content' => true,
            )
        );
    }
}

// Función para iniciar el plugin
function run_mi_sso_plugin() {
	$plugin = new SSO_Core();
	$plugin->run();
}
 
run_mi_sso_plugin();
 
// Registrar el script de desinstalación
register_uninstall_hook( __FILE__, 'mi_sso_uninstall' );
 
function mi_sso_uninstall() {
    // La lógica de desinstalación está en uninstall.php
    // WordPress lo llama automáticamente.
}

/**
 * Verificar si Paid Member Subscriptions está activo
 */
function mi_sso_is_pms_active() {
    return class_exists('PMS_Plugin') || function_exists('pms_get_subscription_plans');
}

/**
 * Hook para mostrar aviso si PMS no está activo en el Host
 */
add_action('admin_notices', 'mi_sso_pms_dependency_notice');

function mi_sso_pms_dependency_notice() {
    $settings = get_option('sso_plugin_settings');
    $role = isset($settings['sso_role']) ? $settings['sso_role'] : '';
    
    // Solo mostrar el aviso si este sitio está configurado como Host
    if ($role === 'host' && !mi_sso_is_pms_active()) {
        echo '<div class="notice notice-warning is-dismissible">';
        echo '<p><strong>Mi SSO Plugin Enhanced:</strong> Para utilizar la funcionalidad completa de gestión de planes de servicio en el Host, se requiere que el plugin "Paid Member Subscriptions" esté activo.</p>';
        echo '</div>';
    }
}

