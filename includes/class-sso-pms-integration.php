<?php

/**
 * Clase para la integración con Paid Member Subscriptions Pro
 * 
 * Esta clase maneja la comunicación entre el plugin SSO y PMS Pro,
 * extrayendo información de planes y suscripciones de los usuarios.
 */
class SSO_PMS_Integration {

    /**
     * Constructor
     */
    public function __construct() {
        // Verificar si PMS está activo antes de inicializar
        if (!$this->is_pms_active()) {
            return;
        }
        
        // Hooks para sincronización automática cuando cambian las suscripciones
        add_action('pms_member_subscription_update', array($this, 'on_subscription_update'), 10, 3);
        add_action('pms_member_subscription_insert', array($this, 'on_subscription_insert'), 10, 2);
    }

    /**
     * Verificar si PMS está activo y funcional
     */
    public function is_pms_active() {
        // Verificar que las clases y funciones principales existan
        $has_plugin_class = class_exists('PMS_Plugin');
        $has_plans_function = function_exists('pms_get_subscription_plans');
        $has_subscription_function = function_exists('pms_get_member_subscriptions');
        
        // Verificar que las tablas de base de datos existan
        $has_database_tables = $this->verify_pms_database_tables();
        
        $is_active = $has_plugin_class && $has_plans_function && $has_subscription_function && $has_database_tables;
        
        // Log si hay problemas de compatibilidad
        if (!$is_active) {
            $missing_components = array();
            if (!$has_plugin_class) $missing_components[] = 'PMS_Plugin class';
            if (!$has_plans_function) $missing_components[] = 'pms_get_subscription_plans function';
            if (!$has_subscription_function) $missing_components[] = 'pms_get_member_subscriptions function';
            if (!$has_database_tables) $missing_components[] = 'PMS database tables';
            
            SSO_Logger::log("PMS Pro no está completamente activo. Componentes faltantes: " . implode(', ', $missing_components));
        }
        
        return $is_active;
    }

    /**
     * Verificar que las tablas de base de datos de PMS existan
     */
    private function verify_pms_database_tables() {
        global $wpdb;
        
        $required_tables = array(
            $wpdb->prefix . 'pms_member_subscriptions',
            $wpdb->prefix . 'pms_member_subscription_meta'
        );
        
        foreach ($required_tables as $table) {
            $table_exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
            if (!$table_exists) {
                return false;
            }
        }
        
        return true;
    }

    /**
     * Obtener el plan activo de un usuario desde PMS
     * 
     * @param int $user_id ID del usuario
     * @return array|false Información del plan activo o false si no tiene plan activo
     */
    public function get_user_active_plan($user_id) {
        if (!$this->is_pms_active()) {
            // Fallback: usar metadatos de usuario si PMS no está disponible
            return $this->get_user_plan_fallback($user_id);
        }

        try {
            // Obtener las suscripciones del usuario desde PMS
            $user_subscriptions = pms_get_member_subscriptions(array('user_id' => $user_id));
            
            if (empty($user_subscriptions)) {
                return $this->get_user_plan_fallback($user_id);
            }

            // Buscar la suscripción activa más reciente
            $active_subscription = null;
            foreach ($user_subscriptions as $subscription) {
                if ($subscription->status === 'active') {
                    if (!$active_subscription || strtotime($subscription->start_date) > strtotime($active_subscription->start_date)) {
                        $active_subscription = $subscription;
                    }
                }
            }

            if (!$active_subscription) {
                return $this->get_user_plan_fallback($user_id);
            }

            // Obtener detalles del plan desde PMS
            $plan = pms_get_subscription_plan($active_subscription->subscription_plan_id);
            
            if (!$plan) {
                SSO_Logger::log("Plan no encontrado para suscripción ID: {$active_subscription->subscription_plan_id}");
                return $this->get_user_plan_fallback($user_id);
            }

            // Obtener roles asociados al plan en PMS
            $plan_roles = $this->get_plan_roles($plan->id);
            
            // Obtener capacidades personalizadas (si las hay)
            $plan_capabilities = $this->get_plan_capabilities($plan->id);

            $plan_data = array(
                'id' => $plan->id,
                'name' => $plan->name,
                'subscription_id' => $active_subscription->id,
                'status' => $active_subscription->status,
                'start_date' => $active_subscription->start_date,
                'expiration_date' => $active_subscription->expiration_date,
                'roles' => $plan_roles,
                'capabilities' => $plan_capabilities,
                'price' => $plan->price ?? '',
                'duration' => $plan->duration ?? '',
                'duration_unit' => $plan->duration_unit ?? ''
            );

            // Guardar en metadatos como backup
            $this->cache_user_plan_data($user_id, $plan_data);

            return $plan_data;

        } catch (Exception $e) {
            SSO_Logger::log("Error obteniendo plan de usuario {$user_id}: " . $e->getMessage());
            return $this->get_user_plan_fallback($user_id);
        }
    }

    /**
     * Obtener plan de usuario usando metadatos como fallback
     * 
     * @param int $user_id ID del usuario
     * @return array|false Información del plan o false
     */
    private function get_user_plan_fallback($user_id) {
        $cached_plan = get_user_meta($user_id, '_sso_cached_plan_data', true);
        
        if (!empty($cached_plan) && is_array($cached_plan)) {
            // Verificar que los datos no sean demasiado antiguos (24 horas)
            $cache_time = get_user_meta($user_id, '_sso_cached_plan_timestamp', true);
            if ($cache_time && (time() - $cache_time) < 86400) {
                SSO_Logger::log("Usando plan en cache para usuario {$user_id} (PMS no disponible)");
                return $cached_plan;
            }
        }

        // Si no hay cache válido, crear plan básico basado en rol actual
        $user = get_user_by('id', $user_id);
        if (!$user) {
            return false;
        }

        $primary_role = $user->roles[0] ?? 'subscriber';
        
        return array(
            'id' => 'fallback_' . $primary_role,
            'name' => 'Plan Básico (' . ucfirst($primary_role) . ')',
            'subscription_id' => 0,
            'status' => 'active',
            'start_date' => date('Y-m-d H:i:s'),
            'expiration_date' => '',
            'roles' => array($primary_role),
            'capabilities' => array(),
            'price' => '',
            'duration' => '',
            'duration_unit' => '',
            'is_fallback' => true
        );
    }

    /**
     * Guardar datos de plan en cache para fallback
     * 
     * @param int $user_id ID del usuario
     * @param array $plan_data Datos del plan
     */
    private function cache_user_plan_data($user_id, $plan_data) {
        update_user_meta($user_id, '_sso_cached_plan_data', $plan_data);
        update_user_meta($user_id, '_sso_cached_plan_timestamp', time());
    }

    /**
     * Obtener roles asociados a un plan de PMS
     * 
     * @param int $plan_id ID del plan
     * @return array Array de nombres de roles
     */
    public function get_plan_roles($plan_id) {
        // PMS almacena los roles en los metadatos del plan
        $roles = get_post_meta($plan_id, 'pms_subscription_plan_user_role', true);
        
        if (empty($roles)) {
            // Si no hay roles específicos, usar el rol por defecto
            return array(get_option('default_role', 'subscriber'));
        }
        
        // Si es un string, convertir a array
        if (is_string($roles)) {
            return array($roles);
        }
        
        return is_array($roles) ? $roles : array($roles);
    }

    /**
     * Obtener capacidades personalizadas asociadas a un plan
     * 
     * @param int $plan_id ID del plan
     * @return array Array de capacidades personalizadas
     */
    public function get_plan_capabilities($plan_id) {
        // Capacidades personalizadas almacenadas como metadatos del plan
        $capabilities = get_post_meta($plan_id, 'sso_plan_custom_capabilities', true);
        
        if (empty($capabilities)) {
            return array();
        }
        
        // Si es un string serializado, deserializar
        if (is_string($capabilities)) {
            $unserialized = maybe_unserialize($capabilities);
            return is_array($unserialized) ? $unserialized : array();
        }
        
        return is_array($capabilities) ? $capabilities : array();
    }

    /**
     * Obtener todos los planes disponibles en PMS
     * 
     * @return array Array de planes con sus detalles
     */
    public function get_all_plans() {
        if (!$this->is_pms_active()) {
            return array();
        }

        $plans = pms_get_subscription_plans();
        $formatted_plans = array();

        foreach ($plans as $plan) {
            $formatted_plans[] = array(
                'id' => $plan->id,
                'name' => $plan->name,
                'description' => $plan->description,
                'price' => $plan->price,
                'duration' => $plan->duration,
                'duration_unit' => $plan->duration_unit,
                'roles' => $this->get_plan_roles($plan->id),
                'capabilities' => $this->get_plan_capabilities($plan->id),
                'status' => $plan->status
            );
        }

        return $formatted_plans;
    }

    /**
     * Verificar si un usuario tiene una suscripción activa
     * 
     * @param int $user_id ID del usuario
     * @return bool True si tiene suscripción activa, false en caso contrario
     */
    public function user_has_active_subscription($user_id) {
        $plan = $this->get_user_active_plan($user_id);
        return $plan !== false && $plan['status'] === 'active';
    }

    /**
     * Obtener el estado de suscripción de un usuario
     * 
     * @param int $user_id ID del usuario
     * @return string Estado de la suscripción (active, expired, cancelled, none)
     */
    public function get_user_subscription_status($user_id) {
        $plan = $this->get_user_active_plan($user_id);
        
        if (!$plan) {
            return 'none';
        }
        
        return $plan['status'];
    }

    /**
     * Hook ejecutado cuando se actualiza una suscripción en PMS
     * 
     * @param int $subscription_id ID de la suscripción
     * @param array $data Datos de la suscripción
     * @param array $old_data Datos anteriores de la suscripción
     */
    public function on_subscription_update($subscription_id, $data, $old_data) {
        // Obtener el usuario de la suscripción
        $subscription = pms_get_member_subscription($subscription_id);
        
        if (!$subscription) {
            return;
        }

        $user_id = $subscription->user_id;
        
        // Log del cambio de suscripción
        SSO_Logger::log("Suscripción actualizada para usuario ID {$user_id}. Suscripción ID: {$subscription_id}");
        
        // Aquí se podría implementar la notificación a sitios Cliente
        // mediante webhooks si se desea sincronización en tiempo real
        $this->notify_clients_of_plan_change($user_id);
    }

    /**
     * Hook ejecutado cuando se crea una nueva suscripción en PMS
     * 
     * @param int $subscription_id ID de la nueva suscripción
     * @param array $data Datos de la suscripción
     */
    public function on_subscription_insert($subscription_id, $data) {
        // Obtener el usuario de la suscripción
        $subscription = pms_get_member_subscription($subscription_id);
        
        if (!$subscription) {
            return;
        }

        $user_id = $subscription->user_id;
        
        // Log de la nueva suscripción
        SSO_Logger::log("Nueva suscripción creada para usuario ID {$user_id}. Suscripción ID: {$subscription_id}");
        
        // Notificar a sitios Cliente del nuevo plan
        $this->notify_clients_of_plan_change($user_id);
    }

    /**
     * Notificar a sitios Cliente sobre cambios en el plan de un usuario
     * 
     * @param int $user_id ID del usuario cuyo plan cambió
     */
    private function notify_clients_of_plan_change($user_id) {
        // Esta función podría implementar webhooks para notificar
        // a los sitios Cliente sobre cambios de plan en tiempo real
        
        // Por ahora, solo registramos el evento
        SSO_Logger::log("Cambio de plan detectado para usuario ID {$user_id}. Los sitios Cliente se sincronizarán en el próximo inicio de sesión.");
        
        // TODO: Implementar sistema de webhooks para notificación inmediata
    }

    /**
     * Sincronizar roles de usuario basados en su plan de PMS
     * 
     * @param int $user_id ID del usuario
     * @return bool True si la sincronización fue exitosa
     */
    public function sync_user_roles_from_plan($user_id) {
        $plan = $this->get_user_active_plan($user_id);
        
        if (!$plan) {
            // Si no tiene plan activo, asignar rol por defecto
            $user = new WP_User($user_id);
            $user->set_role(get_option('default_role', 'subscriber'));
            return true;
        }

        $user = new WP_User($user_id);
        
        // Eliminar roles existentes (excepto administrator para evitar bloqueos)
        foreach ($user->roles as $role) {
            if ($role !== 'administrator') {
                $user->remove_role($role);
            }
        }

        // Asignar nuevos roles basados en el plan
        foreach ($plan['roles'] as $role) {
            $user->add_role($role);
        }

        // Asignar capacidades personalizadas
        foreach ($plan['capabilities'] as $capability) {
            $user->add_cap($capability, true);
        }

        SSO_Logger::log("Roles sincronizados para usuario ID {$user_id} basados en plan '{$plan['name']}'");
        
        return true;
    }
}

