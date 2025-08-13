/**
 * Mi SSO Plugin Enhanced - Admin JavaScript
 */

(function($) {
    'use strict';

    $(document).ready(function() {
        // Inicializar funcionalidades
        initRoleToggle();
        initSecretKeyGenerator();
        initConnectionTest();
        initPlanSync();
        initLogsViewer();
        initTabs();
        
        // Mostrar/ocultar secciones según el rol seleccionado
        function initRoleToggle() {
            const $roleSelect = $('#sso_role');
            const $hostSection = $('.sso-host-only').closest('tr');
            const $clientSection = $('.sso-client-only').closest('tr');
            
            function toggleSections() {
                const role = $roleSelect.val();
                
                if (role === 'host') {
                    $hostSection.show();
                    $clientSection.hide();
                } else if (role === 'client') {
                    $hostSection.hide();
                    $clientSection.show();
                } else {
                    $hostSection.hide();
                    $clientSection.hide();
                }
            }
            
            $roleSelect.on('change', toggleSections);
            toggleSections(); // Ejecutar al cargar
        }
        
        // Generador de clave secreta
        function initSecretKeyGenerator() {
            $('#generate_secret_key').on('click', function() {
                const $button = $(this);
                $button.prop('disabled', true).text('Generando...');

                $.ajax({
                    url: sso_ajax.ajax_url,
                    type: 'POST',
                    data: {
                        action: 'sso_generate_secure_key',
                        nonce: sso_ajax.nonce
                    },
                    success: function(response) {
                        if (response.success) {
                            const secretKey = response.data.secure_key;
                            const $input = $('input[name="sso_plugin_settings[sso_secret_key]"]');
                            
                            $input.val(secretKey);
                            $input.attr('type', 'text');
                            
                            // Mostrar la clave generada
                            showGeneratedKey(secretKey);
                            
                            // Mostrar botón de copia
                            $('#copy_secret_key').show();
                        } else {
                            showNotice('error', 'Error al generar la clave: ' + response.data);
                        }
                    },
                    error: function() {
                        showNotice('error', 'Error de conexión al generar la clave.');
                    },
                    complete: function() {
                        $button.prop('disabled', false).text('Generar Nueva Clave');
                    }
                });
            });
            
            // Mostrar clave existente
            $('#show_secret_key').on('click', function() {
                const $button = $(this);
                
                $button.prop('disabled', true).text('Cargando...');
                
                $.ajax({
                    url: sso_ajax.ajax_url,
                    type: 'POST',
                    data: {
                        action: 'sso_get_secret_key',
                        nonce: sso_ajax.nonce
                    },
                    success: function(response) {
                        if (response.success) {
                            $('#secret_key_value').val(response.data.secret_key);
                            $('#secret_key_display').show();
                            $('#copy_secret_key').show();
                            $button.text('Ocultar Clave').off('click').on('click', function() {
                                $('#secret_key_display').hide();
                                $('#copy_secret_key').hide();
                                $(this).text('Mostrar Clave').off('click').on('click', arguments.callee);
                            });
                        } else {
                            showNotice('error', 'Error al obtener la clave: ' + response.data);
                        }
                    },
                    error: function() {
                        showNotice('error', 'Error de conexión al obtener la clave.');
                    },
                    complete: function() {
                        $button.prop('disabled', false);
                    }
                });
            });
            
            // Copiar clave al portapapeles con feedback mejorado
            $('#copy_secret_key').on('click', function() {
                const $button = $(this);
                const $textarea = $('#secret_key_value');
                const $input = $('input[name="sso_plugin_settings[sso_secret_key]"]');
                const $feedback = $('#copy_feedback');
                
                let textToCopy = $textarea.val();
                if (!textToCopy && $input.attr('type') === 'text') {
                    textToCopy = $input.val();
                }
                
                if (textToCopy) {
                    // Cambiar estado del botón
                    const originalText = $button.html();
                    $button.prop('disabled', true).html('<span class="dashicons dashicons-update-alt" style="vertical-align: middle; animation: spin 1s linear infinite;"></span> Copiando...');
                    
                    copyToClipboard(textToCopy).then(function(success) {
                        if (success) {
                            // Mostrar feedback de éxito
                            $feedback.show().fadeIn();
                            $button.html('<span class="dashicons dashicons-yes-alt" style="vertical-align: middle; color: #46b450;"></span> ¡Copiado!');
                            
                            // Seleccionar todo el texto para facilitar verificación visual
                            $textarea.select();
                            
                            // Restaurar botón después de 3 segundos
                            setTimeout(function() {
                                $button.prop('disabled', false).html(originalText);
                                $feedback.fadeOut();
                            }, 3000);
                            
                            showNotice('success', 'Clave copiada al portapapeles. Ahora puede pegarla en los sitios Cliente.');
                        } else {
                            $button.prop('disabled', false).html(originalText);
                            showNotice('error', 'Error al copiar la clave. Seleccione el texto manualmente y use Ctrl+C.');
                        }
                    });
                } else {
                    showNotice('error', 'No hay clave para copiar');
                }
            });
        }
        
                
        function showGeneratedKey(key) {
            const $container = $('.sso-secret-key-container');
            let $display = $container.find('.sso-generated-key');
            
            if ($display.length === 0) {
                $display = $('<div class="sso-generated-key"></div>');
                $container.append($display);
            }
            
            $display.html('<strong>Clave generada:</strong> ' + key + '<br><small>Asegúrese de copiar esta clave y configurarla en todos los sitios SSO.</small>');
        }
        
        // Prueba de conexión
        function initConnectionTest() {
            $('#test_host_connection').on('click', function() {
                const $button = $(this);
                const $result = $('#connection_test_result');
                const hostUrl = $('input[name="sso_plugin_settings[sso_host_url]"]').val();
                const secretKey = $('input[name="sso_plugin_settings[sso_secret_key]"]').val();
                
                if (!hostUrl || !secretKey) {
                    showConnectionResult('error', 'Por favor, ingrese la URL del Host y la clave secreta.');
                    return;
                }
                
                $button.prop('disabled', true).text('Probando...');
                $result.removeClass('success error').hide();
                
                $.ajax({
                    url: sso_ajax.ajax_url,
                    type: 'POST',
                    data: {
                        action: 'sso_test_connection',
                        host_url: hostUrl,
                        secret_key: secretKey,
                        nonce: sso_ajax.nonce
                    },
                    success: function(response) {
                        if (response.success) {
                            showConnectionResult('success', response.data);
                        } else {
                            showConnectionResult('error', response.data);
                        }
                    },
                    error: function() {
                        showConnectionResult('error', 'Error de conexión con el servidor.');
                    },
                    complete: function() {
                        $button.prop('disabled', false).text('Probar Conexión');
                    }
                });
            });
        }
        
        function showConnectionResult(type, message) {
            const $result = $('#connection_test_result');
            $result.removeClass('success error')
                   .addClass(type)
                   .text(message)
                   .show();
        }
        
        // Sincronización de planes
        function initPlanSync() {
            $('#sync_plans_now').on('click', function() {
                const $button = $(this);
                
                $button.prop('disabled', true).html('<span class="sso-loading"></span> Sincronizando...');
                
                $.ajax({
                    url: sso_ajax.ajax_url,
                    type: 'POST',
                    data: {
                        action: 'sso_sync_plans',
                        nonce: sso_ajax.nonce
                    },
                    success: function(response) {
                        if (response.success) {
                            showNotice('success', 'Sincronización completada. ' + response.data.plans_count + ' planes encontrados.');
                            updatePlansDisplay(response.data.plans);
                        } else {
                            showNotice('error', 'Error en la sincronización: ' + response.data);
                        }
                    },
                    error: function() {
                        showNotice('error', 'Error de conexión durante la sincronización.');
                    },
                    complete: function() {
                        $button.prop('disabled', false).text('Sincronizar Planes Ahora');
                    }
                });
            });
        }
        
        function updatePlansDisplay(plans) {
            const $container = $('.sso-plans-display');
            
            if ($container.length === 0) {
                return;
            }
            
            let html = '<h4>Planes Sincronizados:</h4>';
            
            if (plans.length === 0) {
                html += '<p>No se encontraron planes.</p>';
            } else {
                html += '<div class="sso-plans-list">';
                plans.forEach(function(plan) {
                    html += '<div class="sso-plan-item">';
                    html += '<h4>' + escapeHtml(plan.name) + ' (ID: ' + escapeHtml(plan.id) + ')</h4>';
                    html += '<p>' + escapeHtml(plan.description || 'Sin descripción') + '</p>';
                    
                    if (plan.roles && plan.roles.length > 0) {
                        html += '<div class="sso-plan-roles">';
                        html += '<strong>Roles:</strong> ';
                        plan.roles.forEach(function(role) {
                            html += '<span class="sso-role-badge">' + escapeHtml(role) + '</span>';
                        });
                        html += '</div>';
                    }
                    
                    if (plan.capabilities && plan.capabilities.length > 0) {
                        html += '<div class="sso-plan-capabilities">';
                        html += '<strong>Capacidades:</strong> ';
                        plan.capabilities.forEach(function(capability) {
                            html += '<span class="sso-capability-badge">' + escapeHtml(capability) + '</span>';
                        });
                        html += '</div>';
                    }
                    
                    html += '</div>';
                });
                html += '</div>';
            }
            
            $container.html(html);
        }
        
        // Visor de logs
        function initLogsViewer() {
            $('#view_logs').on('click', function() {
                const $button = $(this);
                const $display = $('#logs_display');
                
                $button.prop('disabled', true).text('Cargando logs...');
                
                $.ajax({
                    url: sso_ajax.ajax_url,
                    type: 'POST',
                    data: {
                        action: 'sso_view_logs',
                        nonce: sso_ajax.nonce
                    },
                    success: function(response) {
                        if (response.success) {
                            displayLogs(response.data);
                        } else {
                            $display.html('<p>Error al cargar logs: ' + response.data + '</p>');
                        }
                    },
                    error: function() {
                        $display.html('<p>Error de conexión al cargar logs.</p>');
                    },
                    complete: function() {
                        $button.prop('disabled', false).text('Ver Logs Recientes');
                    }
                });
            });
        }
        
        function displayLogs(data) {
            const $display = $('#logs_display');
            let html = '';
            
            if (data.auth_logs && data.auth_logs.length > 0) {
                html += '<h3>Logs de Autenticación (últimos 50)</h3>';
                html += '<div class="sso-logs-container">';
                data.auth_logs.forEach(function(log) {
                    html += '<div class="sso-log-entry auth">';
                    html += '<span class="sso-log-timestamp">' + log.timestamp + '</span>';
                    html += '<span class="sso-log-message">Usuario: ' + escapeHtml(log.user_login) + 
                           ' | Cliente: ' + escapeHtml(log.client_url) + 
                           ' | Plan: ' + escapeHtml(log.plan_name) + '</span>';
                    html += '</div>';
                });
                html += '</div>';
            }
            
            if (data.sync_logs && data.sync_logs.length > 0) {
                html += '<h3>Logs de Sincronización de Planes (últimos 50)</h3>';
                html += '<div class="sso-logs-container">';
                data.sync_logs.forEach(function(log) {
                    html += '<div class="sso-log-entry sync">';
                    html += '<span class="sso-log-timestamp">' + log.sync_timestamp + '</span>';
                    html += '<span class="sso-log-message">Usuario ID: ' + log.user_id + 
                           ' | Plan: ' + escapeHtml(log.plan_name) + 
                           ' | Estado: ' + escapeHtml(log.sync_status) + '</span>';
                    html += '</div>';
                });
                html += '</div>';
            }
            
            if (html === '') {
                html = '<p>No se encontraron logs.</p>';
            }
            
            $display.html(html);
        }
        
        // Sistema de tabs
        function initTabs() {
            $('.sso-tabs a').on('click', function(e) {
                e.preventDefault();
                
                const $tab = $(this);
                const target = $tab.attr('href');
                
                // Activar tab
                $('.sso-tabs a').removeClass('active');
                $tab.addClass('active');
                
                // Mostrar contenido
                $('.sso-tab-content').removeClass('active');
                $(target).addClass('active');
            });
        }
        
        // Funciones auxiliares
        function showNotice(type, message) {
            const $notice = $('<div class="notice notice-' + type + ' is-dismissible"><p>' + message + '</p></div>');
            $('.wrap h1').after($notice);
            
            // Auto-dismiss después de 5 segundos
            setTimeout(function() {
                $notice.fadeOut();
            }, 5000);
        }
        
        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, function(m) { return map[m]; });
        }
        
        function copyToClipboard(text) {
            return new Promise(function(resolve) {
                // Método 1: Clipboard API moderno (requiere HTTPS)
                if (navigator.clipboard && window.isSecureContext) {
                    navigator.clipboard.writeText(text).then(function() {
                        console.log('Texto copiado al portapapeles usando Clipboard API');
                        resolve(true);
                    }).catch(function(err) {
                        console.error('Error con Clipboard API: ', err);
                        // Intentar fallback
                        resolve(fallbackCopyToClipboard(text));
                    });
                } else {
                    // Fallback para navegadores antiguos o HTTP
                    resolve(fallbackCopyToClipboard(text));
                }
            });
        }
        
        function fallbackCopyToClipboard(text) {
            // Método 2: execCommand (deprecated pero ampliamente soportado)
            const textArea = document.createElement('textarea');
            textArea.value = text;
            
            // Hacer el textarea invisible pero accesible
            textArea.style.position = 'fixed';
            textArea.style.left = '-9999px';
            textArea.style.top = '-9999px';
            textArea.style.opacity = '0';
            textArea.style.pointerEvents = 'none';
            textArea.style.zIndex = '-1';
            textArea.setAttribute('readonly', '');
            textArea.setAttribute('tabindex', '-1');
            
            document.body.appendChild(textArea);
            
            // Seleccionar el texto
            textArea.focus();
            textArea.select();
            textArea.setSelectionRange(0, text.length);
            
            let success = false;
            try {
                success = document.execCommand('copy');
                console.log('Texto copiado usando execCommand: ' + success);
            } catch (err) {
                console.error('Error con execCommand: ', err);
                
                // Método 3: Mostrar modal con instrucciones manuales
                success = showManualCopyModal(text);
            }
            
            document.body.removeChild(textArea);
            return success;
        }
        
        function showManualCopyModal(text) {
            // Crear modal para copia manual
            const modal = document.createElement('div');
            modal.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background: rgba(0,0,0,0.7);
                z-index: 999999;
                display: flex;
                align-items: center;
                justify-content: center;
            `;
            
            const modalContent = document.createElement('div');
            modalContent.style.cssText = `
                background: white;
                padding: 30px;
                border-radius: 8px;
                max-width: 600px;
                width: 90%;
                box-shadow: 0 4px 20px rgba(0,0,0,0.3);
            `;
            
            modalContent.innerHTML = `
                <h3 style="margin-top: 0; color: #333;">Copiar Clave Secreta</h3>
                <p style="color: #666; margin-bottom: 15px;">
                    Por favor, seleccione todo el texto de abajo y cópielo manualmente usando Ctrl+C (Cmd+C en Mac):
                </p>
                <textarea readonly style="
                    width: 100%; 
                    height: 120px; 
                    font-family: monospace; 
                    font-size: 12px; 
                    border: 2px solid #0073aa; 
                    border-radius: 4px; 
                    padding: 10px;
                    resize: none;
                    background: #f9f9f9;
                " onclick="this.select()">${text}</textarea>
                <div style="margin-top: 20px; text-align: right;">
                    <button type="button" onclick="this.closest('[style*=fixed]').remove()" 
                            style="
                                background: #0073aa; 
                                color: white; 
                                border: none; 
                                padding: 10px 20px; 
                                border-radius: 4px; 
                                cursor: pointer;
                                font-size: 14px;
                            ">Cerrar</button>
                </div>
            `;
            
            modal.appendChild(modalContent);
            document.body.appendChild(modal);
            
            // Auto-seleccionar el texto
            const textarea = modalContent.querySelector('textarea');
            setTimeout(() => {
                textarea.focus();
                textarea.select();
            }, 100);
            
            // Cerrar modal al hacer clic fuera
            modal.addEventListener('click', function(e) {
                if (e.target === modal) {
                    modal.remove();
                }
            });
            
            return true; // Consideramos exitoso mostrar el modal
        }
        
        // Validación de formulario
        $('form').on('submit', function() {
            const role = $('#sso_role').val();
            const secretKey = $('input[name="sso_plugin_settings[sso_secret_key]"]').val();
            
            if (!role) {
                alert('Por favor, seleccione el rol del sitio (Host o Cliente).');
                return false;
            }
            
            if (!secretKey) {
                alert('Por favor, configure la clave secreta compartida.');
                return false;
            }
            
            if (role === 'client') {
                const hostUrl = $('input[name="sso_plugin_settings[sso_host_url]"]').val();
                if (!hostUrl) {
                    alert('Por favor, configure la URL del Host.');
                    return false;
                }
            }
            
            if (role === 'host') {
                const allowedClients = $('textarea[name="sso_plugin_settings[sso_allowed_clients]"]').val();
                if (!allowedClients.trim()) {
                    alert('Por favor, configure al menos un cliente autorizado.');
                    return false;
                }
            }
            
            return true;
        });
        
        // Auto-refresh de estadísticas cada 30 segundos
        setInterval(function() {
            if ($('.sso-stats-grid').length > 0) {
                refreshStats();
            }
        }, 30000);
        
        function refreshStats() {
            // Implementar actualización de estadísticas si es necesario
            // Por ahora, solo un placeholder
        }
        
        // Agregar estilos CSS dinámicamente para animaciones
        $('<style>')
            .prop('type', 'text/css')
            .html(`
                @keyframes spin {
                    0% { transform: rotate(0deg); }
                    100% { transform: rotate(360deg); }
                }
                
                .sso-loading {
                    display: inline-block;
                    width: 16px;
                    height: 16px;
                    border: 2px solid #f3f3f3;
                    border-top: 2px solid #0073aa;
                    border-radius: 50%;
                    animation: spin 1s linear infinite;
                }
                
                .sso-secret-key-container .notice {
                    margin: 10px 0;
                    padding: 8px 12px;
                }
                
                .sso-key-copied {
                    background-color: #d4edda;
                    border-color: #c3e6cb;
                    color: #155724;
                    border-radius: 4px;
                    padding: 8px 12px;
                    margin-top: 10px;
                    animation: fadeInOut 3s ease-in-out;
                }
                
                @keyframes fadeInOut {
                    0% { opacity: 0; transform: translateY(-10px); }
                    20% { opacity: 1; transform: translateY(0); }
                    80% { opacity: 1; transform: translateY(0); }
                    100% { opacity: 0; transform: translateY(-10px); }
                }
                
                .sso-plan-item {
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    padding: 15px;
                    margin-bottom: 15px;
                    background: #fff;
                    transition: box-shadow 0.3s ease;
                }
                
                .sso-plan-item:hover {
                    box-shadow: 0 2px 8px rgba(0,0,0,0.1);
                }
                
                .sso-role-badge, .sso-capability-badge {
                    display: inline-block;
                    background: #0073aa;
                    color: white;
                    padding: 2px 8px;
                    border-radius: 3px;
                    font-size: 11px;
                    margin-right: 5px;
                    margin-bottom: 3px;
                }
                
                .sso-capability-badge {
                    background: #46b450;
                }
                
                .sso-log-entry {
                    padding: 8px 12px;
                    border-left: 4px solid #0073aa;
                    margin-bottom: 5px;
                    background: #f9f9f9;
                    font-family: monospace;
                    font-size: 12px;
                }
                
                .sso-log-entry.sync {
                    border-left-color: #46b450;
                }
                
                .sso-log-timestamp {
                    color: #666;
                    margin-right: 10px;
                }
            `)
            .appendTo('head');
    });

})(jQuery);

