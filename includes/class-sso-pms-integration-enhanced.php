<?php

/**
 * Clase de Integración Mejorada con Paid Member Subscriptions Pro
 * 
 * Esta clase implementa la sincronización automática de roles basada en los hooks
 * nativos de PMS Pro, aprovechando su lógica de gestión de suscripciones.
 */
class SSO_PMS_Integration_Enhanced {

    private $settings;
    private $role_mapping;
    
    public function __construct() {
        $this->settings = get_option('sso_plugin_settings', array());
        $this->init_role_mapping();
        $this->init_hooks();
    }

    /**
     * Inicializar mapeo de roles por defecto
     */
    private function init_role_mapping() {
        $this->role_mapping = apply_filters('sso_pms_role_mapping', array(
            'default' => 'subscriber',
            'expired' => 'subscriber',
            'cancelled' => 'subscriber',
            'pending' => 'subscriber'
        ));
    }

    /**
     * Inicializar hooks de PMS Pro
     */
    private function init_hooks() {
        if (!$this->is_pms_active()) {
            return;
        }

        // Hooks principales de PMS Pro para sincronización automática
        add_action('pms_member_subscription_insert', array($this, 'on_subscription_created'), 10, 2);
        add_action('pms_member_subscription_update', array($this, 'on_subscription_updated'), 10, 3);
        add_action('pms_member_subscription_delete', array($this, 'on_subscription_deleted'), 10, 1);
        
        // Hooks específicos para cambios de estado
        add_action('pms_subscription_status_changed', array($this, 'on_subscription_status_changed'), 10, 3);
        
        // Hook para cuando PMS Pro cambia roles automáticamente
        add_action('pms_subscription_plan_user_role_changed', array($this, 'on_pms_role_changed'), 10, 3);
        
        // Hooks de pagos para activación inmediata
        add_action('pms_payment_completed', array($this, 'on_payment_completed'), 10, 2);
        add_action('pms_payment_failed', array($this, 'on_payment_failed'), 10, 2);
        
        // Hook para expiración automática de suscripciones
        add_action('pms_cron_process_member_subscriptions_payments', array($this, 'sync_expired_subscriptions'), 20);
        
        // Hook personalizado para sincronización manual
        add_action('sso_sync_user_subscription', array($this, 'sync_user_subscription_manually'), 10, 1);
    }

    /**
     * Verificar si PMS Pro está activo
     */
    public function is_pms_active() {
        return class_exists('PMS_Plugin') || function_exists('pms_get_subscription_plans');
    }

    /**
     * Manejar creación de nueva suscripción
     */
    public function on_subscription_created($subscription_id, $data) {
        SSO_Logger::log("Nueva suscripción creada: ID {$subscription_id}");
        
        $subscription = pms_get_member_subscription($subscription_id);
        if (!$subscription) {
            return;
        }

        $user_id = $subscription->user_id;
        $plan_id = $subscription->subscription_plan_id;
        
        // Obtener información del plan
        $plan = pms_get_subscription_plan($plan_id);
        if (!$plan) {
            SSO_Logger::log("Plan no encontrado para suscripción {$subscription_id}");
            return;
        }

        // Sincronizar inmediatamente si la suscripción está activa
        if ($subscription->status === 'active') {
            $this->sync_user_role_to_all_sites($user_id, $plan, $subscription->status, 'subscription_created');
        }
    }

    /**
     * Manejar actualización de suscripción
     */
    public function on_subscription_updated($subscription_id, $new_data, $old_data) {
        SSO_Logger::log("Suscripción actualizada: ID {$subscription_id}");
        
        $subscription = pms_get_member_subscription($subscription_id);
        if (!$subscription) {
            return;
        }

        $user_id = $subscription->user_id;
        $plan_id = $subscription->subscription_plan_id;
        
        // Verificar si cambió el estado o el plan
        $status_changed = isset($old_data['status']) && $old_data['status'] !== $new_data['status'];
        $plan_changed = isset($old_data['subscription_plan_id']) && $old_data['subscription_plan_id'] !== $new_data['subscription_plan_id'];
        
        if ($status_changed || $plan_changed) {
            $plan = pms_get_subscription_plan($plan_id);
            if ($plan) {
                $action = $status_changed ? 'status_changed' : 'plan_changed';
                $this->sync_user_role_to_all_sites($user_id, $plan, $subscription->status, $action);
            }
        }
    }

    /**
     * Manejar eliminación de suscripción
     */
    public function on_subscription_deleted($subscription_id) {
        SSO_Logger::log("Suscripción eliminada: ID {$subscription_id}");
        
        // Obtener información antes de que se elimine
        $subscription = pms_get_member_subscription($subscription_id);
        if ($subscription) {
            $user_id = $subscription->user_id;
            
            // Verificar si el usuario tiene otras suscripciones activas
            $active_subscriptions = pms_get_member_subscriptions(array(
                'user_id' => $user_id,
                'status' => 'active'
            ));
            
            // Si no tiene otras suscripciones activas, revertir al rol por defecto
            if (empty($active_subscriptions) || count($active_subscriptions) <= 1) {
                $this->revert_user_to_default_role($user_id, 'subscription_deleted');
            }
        }
    }

    /**
     * Manejar cambio de estado de suscripción
     */
    public function on_subscription_status_changed($subscription_id, $old_status, $new_status) {
        SSO_Logger::log("Estado de suscripción cambiado: ID {$subscription_id}, {$old_status} -> {$new_status}");
        
        $subscription = pms_get_member_subscription($subscription_id);
        if (!$subscription) {
            return;
        }

        $user_id = $subscription->user_id;
        $plan_id = $subscription->subscription_plan_id;
        $plan = pms_get_subscription_plan($plan_id);
        
        if (!$plan) {
            return;
        }

        // Manejar diferentes cambios de estado
        switch ($new_status) {
            case 'active':
                $this->sync_user_role_to_all_sites($user_id, $plan, $new_status, 'activated');
                break;
                
            case 'expired':
            case 'cancelled':
                $this->handle_subscription_deactivation($user_id, $new_status);
                break;
                
            case 'pending':
                // Para suscripciones pendientes, mantener rol actual pero registrar el evento
                SSO_Logger::log("Suscripción pendiente para usuario {$user_id}, manteniendo rol actual");
                break;
        }
    }

    /**
     * Manejar cuando PMS Pro cambia roles automáticamente
     */
    public function on_pms_role_changed($user_id, $old_role, $new_role) {
        SSO_Logger::log("PMS Pro cambió rol del usuario {$user_id}: {$old_role} -> {$new_role}");
        
        // Sincronizar el cambio de rol a todos los sitios cliente
        $this->sync_role_change_to_clients($user_id, $new_role, 'pms_role_change');
    }

    /**
     * Manejar pago completado
     */
    public function on_payment_completed($payment_id, $payment_data) {
        if (!isset($payment_data['user_id'])) {
            return;
        }

        $user_id = $payment_data['user_id'];
        
        // Obtener suscripción asociada al pago
        $subscription = $this->get_subscription_by_payment($payment_id);
        if ($subscription && $subscription->status === 'active') {
            $plan = pms_get_subscription_plan($subscription->subscription_plan_id);
            if ($plan) {
                $this->sync_user_role_to_all_sites($user_id, $plan, 'active', 'payment_completed');
            }
        }
    }

    /**
     * Manejar pago fallido
     */
    public function on_payment_failed($payment_id, $payment_data) {
        if (!isset($payment_data['user_id'])) {
            return;
        }

        $user_id = $payment_data['user_id'];
        SSO_Logger::log("Pago fallido para usuario {$user_id}, verificando estado de suscripciones");
        
        // Verificar si el usuario aún tiene suscripciones activas
        $active_subscriptions = pms_get_member_subscriptions(array(
            'user_id' => $user_id,
            'status' => 'active'
        ));
        
        if (empty($active_subscriptions)) {
            $this->revert_user_to_default_role($user_id, 'payment_failed');
        }
    }

    /**
     * Sincronizar suscripciones expiradas (ejecutado por cron)
     */
    public function sync_expired_subscriptions() {
        SSO_Logger::log("Ejecutando sincronización de suscripciones expiradas");
        
        // Obtener suscripciones que expiraron recientemente
        global $wpdb;
        $expired_subscriptions = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}pms_member_subscriptions 
             WHERE status = 'expired' 
             AND expiration_date >= %s 
             AND expiration_date <= %s",
            date('Y-m-d H:i:s', strtotime('-1 hour')),
            date('Y-m-d H:i:s')
        ));

        foreach ($expired_subscriptions as $subscription) {
            $this->handle_subscription_deactivation($subscription->user_id, 'expired');
        }
    }

    /**
     * Sincronizar rol de usuario a todos los sitios
     */
    private function sync_user_role_to_all_sites($user_id, $plan, $status, $action) {
        $user = get_user_by('id', $user_id);
        if (!$user) {
            SSO_Logger::log("Usuario {$user_id} no encontrado para sincronización");
            return;
        }

        // Obtener rol del plan
        $plan_role = $this->get_plan_role($plan);
        
        // Actualizar rol en el Host (sitio actual)
        $this->update_user_role_locally($user_id, $plan_role, $action);
        
        // Sincronizar a sitios Cliente
        $this->sync_role_to_client_sites($user, $plan_role, $plan, $action);
        
        // Registrar evento de sincronización
        $this->log_role_sync_event($user_id, $plan_role, $plan, $action);
    }

    /**
     * Obtener rol asociado a un plan
     */
    private function get_plan_role($plan) {
        // Verificar si el plan tiene un rol específico configurado
        $plan_role = get_post_meta($plan->id, 'pms_subscription_plan_user_role', true);
        
        if (empty($plan_role)) {
            // Si no hay rol específico, usar mapeo por defecto basado en el nombre del plan
            $plan_name_lower = strtolower($plan->name);
            
            if (strpos($plan_name_lower, 'premium') !== false || strpos($plan_name_lower, 'pro') !== false) {
                $plan_role = 'sso_premium_member';
            } elseif (strpos($plan_name_lower, 'basic') !== false || strpos($plan_name_lower, 'starter') !== false) {
                $plan_role = 'sso_basic_member';
            } else {
                $plan_role = 'subscriber';
            }
        }
        
        return apply_filters('sso_pms_plan_role', $plan_role, $plan);
    }

    /**
     * Actualizar rol de usuario localmente
     */
    private function update_user_role_locally($user_id, $new_role, $action) {
        $user = new WP_User($user_id);
        
        if (!$user->exists()) {
            return;
        }

        // Preservar roles de administrador
        $preserve_admin = isset($this->settings['sso_preserve_admin_roles']) ? $this->settings['sso_preserve_admin_roles'] : true;
        
        if ($preserve_admin && in_array('administrator', $user->roles)) {
            SSO_Logger::log("Preservando rol de administrador para usuario {$user_id}");
            return;
        }

        // Verificar si el rol existe, si no, crearlo
        if (!get_role($new_role)) {
            $this->create_missing_role($new_role);
        }

        // Remover roles no administrativos
        foreach ($user->roles as $role) {
            if (!in_array($role, array('administrator', 'super_admin'))) {
                $user->remove_role($role);
            }
        }

        // Asignar nuevo rol
        $user->add_role($new_role);
        
        SSO_Logger::log("Rol actualizado localmente para usuario {$user_id}: {$new_role} (acción: {$action})");
    }

    /**
     * Sincronizar rol a sitios Cliente
     */
    private function sync_role_to_client_sites($user, $new_role, $plan, $action) {
        // Solo sincronizar si este es el Host
        if (!isset($this->settings['sso_role']) || $this->settings['sso_role'] !== 'host') {
            return;
        }

        $allowed_clients = $this->get_allowed_clients();
        if (empty($allowed_clients)) {
            return;
        }

        $secret_key = isset($this->settings['sso_secret_key']) ? SSO_Helper::sso_decrypt($this->settings['sso_secret_key']) : '';
        if (empty($secret_key)) {
            SSO_Logger::log("Clave secreta no disponible para sincronización");
            return;
        }

        $sync_data = array(
            'user_email' => $user->user_email,
            'user_login' => $user->user_login,
            'new_role' => $new_role,
            'plan_id' => $plan->id,
            'plan_name' => $plan->name,
            'action' => $action,
            'timestamp' => current_time('mysql'),
            'host_secret' => $secret_key
        );

        foreach ($allowed_clients as $client_url) {
            $this->send_role_sync_to_client($client_url, $sync_data);
        }
    }

    /**
     * Enviar sincronización de rol a un cliente específico
     */
    private function send_role_sync_to_client($client_url, $sync_data) {
        $sync_url = trailingslashit($client_url) . 'wp-json/sso/v1/sync-role';

        $args = array(
            'body' => $sync_data,
            'timeout' => 15,
            'sslverify' => true,
            'headers' => array(
                'Content-Type' => 'application/x-www-form-urlencoded',
                'User-Agent' => 'SSO-Host/' . MI_SSO_PLUGIN_VERSION,
            ),
        );

        $response = wp_remote_post($sync_url, $args);

        if (is_wp_error($response)) {
            SSO_Logger::log("Error sincronizando rol a {$client_url}: " . $response->get_error_message());
        } else {
            $response_code = wp_remote_retrieve_response_code($response);
            if ($response_code === 200) {
                SSO_Logger::log("Rol sincronizado exitosamente a {$client_url} para usuario {$sync_data['user_email']}");
            } else {
                SSO_Logger::log("Error sincronizando rol a {$client_url}: Código {$response_code}");
            }
        }
    }

    /**
     * Manejar desactivación de suscripción
     */
    private function handle_subscription_deactivation($user_id, $reason) {
        // Verificar si el usuario tiene otras suscripciones activas
        $active_subscriptions = pms_get_member_subscriptions(array(
            'user_id' => $user_id,
            'status' => 'active'
        ));

        if (empty($active_subscriptions)) {
            // No tiene suscripciones activas, revertir al rol por defecto
            $this->revert_user_to_default_role($user_id, $reason);
        } else {
            // Tiene otras suscripciones activas, sincronizar con la de mayor prioridad
            $highest_priority_subscription = $this->get_highest_priority_subscription($active_subscriptions);
            if ($highest_priority_subscription) {
                $plan = pms_get_subscription_plan($highest_priority_subscription->subscription_plan_id);
                if ($plan) {
                    $this->sync_user_role_to_all_sites($user_id, $plan, 'active', 'subscription_priority_change');
                }
            }
        }
    }

    /**
     * Revertir usuario al rol por defecto
     */
    private function revert_user_to_default_role($user_id, $reason) {
        $default_role = $this->role_mapping['default'];
        
        // Crear un objeto de plan ficticio para el rol por defecto
        $default_plan = (object) array(
            'id' => 'default',
            'name' => 'Plan por Defecto'
        );

        $this->sync_user_role_to_all_sites($user_id, $default_plan, 'default', $reason);
    }

    /**
     * Obtener suscripción de mayor prioridad
     */
    private function get_highest_priority_subscription($subscriptions) {
        if (empty($subscriptions)) {
            return null;
        }

        // Ordenar por precio del plan (mayor precio = mayor prioridad)
        usort($subscriptions, function($a, $b) {
            $plan_a = pms_get_subscription_plan($a->subscription_plan_id);
            $plan_b = pms_get_subscription_plan($b->subscription_plan_id);
            
            $price_a = $plan_a ? floatval($plan_a->price) : 0;
            $price_b = $plan_b ? floatval($plan_b->price) : 0;
            
            return $price_b <=> $price_a; // Orden descendente
        });

        return $subscriptions[0];
    }

    /**
     * Crear rol faltante
     */
    private function create_missing_role($role_name) {
        $role_capabilities = array(
            'read' => true,
        );

        // Capacidades específicas según el tipo de rol
        if (strpos($role_name, 'premium') !== false) {
            $role_capabilities['access_premium_content'] = true;
            $role_capabilities['view_premium_reports'] = true;
            $role_capabilities['upload_files'] = true;
        } elseif (strpos($role_name, 'basic') !== false) {
            $role_capabilities['access_basic_content'] = true;
        }

        add_role(
            $role_name,
            ucwords(str_replace('_', ' ', $role_name)),
            $role_capabilities
        );

        SSO_Logger::log("Rol '{$role_name}' creado automáticamente");
    }

    /**
     * Obtener clientes autorizados
     */
    private function get_allowed_clients() {
        $allowed_clients_raw = isset($this->settings['sso_allowed_clients']) ? $this->settings['sso_allowed_clients'] : '';
        return array_filter(array_map('trim', explode("\n", $allowed_clients_raw)));
    }

    /**
     * Obtener suscripción por ID de pago
     */
    private function get_subscription_by_payment($payment_id) {
        global $wpdb;
        
        $subscription_id = $wpdb->get_var($wpdb->prepare(
            "SELECT subscription_id FROM {$wpdb->prefix}pms_payments WHERE id = %d",
            $payment_id
        ));

        if ($subscription_id) {
            return pms_get_member_subscription($subscription_id);
        }

        return null;
    }

    /**
     * Registrar evento de sincronización de rol
     */
    private function log_role_sync_event($user_id, $role, $plan, $action) {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_plan_sync_log';
        
        $log_data = array(
            'user_id' => $user_id,
            'client_url' => home_url(),
            'plan_id' => $plan->id,
            'plan_name' => $plan->name,
            'roles_synced' => json_encode(array($role)),
            'capabilities_synced' => json_encode(array()),
            'sync_timestamp' => current_time('mysql'),
            'sync_status' => 'success',
            'error_message' => ''
        );

        $wpdb->insert(
            $table_name,
            $log_data,
            array('%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s')
        );
    }

    /**
     * Sincronización manual de suscripción de usuario
     */
    public function sync_user_subscription_manually($user_id) {
        $active_subscriptions = pms_get_member_subscriptions(array(
            'user_id' => $user_id,
            'status' => 'active'
        ));

        if (!empty($active_subscriptions)) {
            $subscription = $this->get_highest_priority_subscription($active_subscriptions);
            if ($subscription) {
                $plan = pms_get_subscription_plan($subscription->subscription_plan_id);
                if ($plan) {
                    $this->sync_user_role_to_all_sites($user_id, $plan, 'active', 'manual_sync');
                }
            }
        } else {
            $this->revert_user_to_default_role($user_id, 'manual_sync_no_active');
        }
    }

    /**
     * Sincronizar cambio de rol a clientes (para uso interno)
     */
    private function sync_role_change_to_clients($user_id, $new_role, $action) {
        $user = get_user_by('id', $user_id);
        if (!$user) {
            return;
        }

        // Crear objeto de plan ficticio para el cambio de rol directo
        $role_plan = (object) array(
            'id' => 'role_change',
            'name' => 'Cambio de Rol Directo'
        );

        $this->sync_role_to_client_sites($user, $new_role, $role_plan, $action);
    }

    /**
     * Obtener estadísticas de sincronización
     */
    public function get_sync_statistics() {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'sso_plan_sync_log';
        
        $stats = array(
            'total_syncs' => $wpdb->get_var("SELECT COUNT(*) FROM {$table_name}"),
            'successful_syncs' => $wpdb->get_var("SELECT COUNT(*) FROM {$table_name} WHERE sync_status = 'success'"),
            'failed_syncs' => $wpdb->get_var("SELECT COUNT(*) FROM {$table_name} WHERE sync_status = 'error'"),
            'last_sync' => $wpdb->get_var("SELECT MAX(sync_timestamp) FROM {$table_name}"),
            'unique_users' => $wpdb->get_var("SELECT COUNT(DISTINCT user_id) FROM {$table_name}")
        );

        return $stats;
    }
}

// Inicializar la integración mejorada
global $sso_pms_integration_enhanced;
$sso_pms_integration_enhanced = new SSO_PMS_Integration_Enhanced();