jQuery(document).ready(function($) {
    'use strict';

    function toggleSsoFields() {
        var role = $('#sso_role').val();
        var hostUrlRow = $('#sso_host_url').closest('tr');
        var allowedClientsRow = $('#sso_allowed_clients').closest('tr');
        var secretKeyRow = $('#sso_secret_key').closest('tr');
        var generateKeyBtn = $('#sso_generate_key_btn');
        var sloRow = $('#sso_slo_enabled').closest('tr');

        hostUrlRow.hide();
        allowedClientsRow.hide();
        secretKeyRow.hide();
        sloRow.hide();

        if (role === 'host') {
            allowedClientsRow.show();
            secretKeyRow.show();
            generateKeyBtn.show();
            sloRow.show();
        } else if (role === 'client') {
            hostUrlRow.show();
            secretKeyRow.show();
            generateKeyBtn.hide();
            sloRow.show();
        }
    }

    toggleSsoFields();
    $('#sso_role').on('change', toggleSsoFields);

    $('#sso_generate_key_btn').on('click', function(e) {
        e.preventDefault();
        var $button = $(this);
        $button.prop('disabled', true).text('Generando...');

        $.ajax({
            url: sso_ajax_object.ajax_url,
            type: 'POST',
            data: {
                action: 'sso_generate_key',
                nonce: sso_ajax_object.nonce
            },
            success: function(response) {
                if (response.success) {
                    $('#sso_secret_key').val(response.data.key);
                } else {
                    alert('Error: ' + response.data);
                }
            },
            error: function() {
                alert('Error de comunicación con el servidor.');
            },
            complete: function() {
                $button.prop('disabled', false).text('Generar Clave');
            }
        });
    });
});