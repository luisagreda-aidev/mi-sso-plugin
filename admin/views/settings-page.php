<div class="wrap">
    <h1><?php echo esc_html( get_admin_page_title() ); ?></h1>
    <form action="options.php" method="post">
        <?php
        settings_fields( 'sso_plugin_option_group' );
        do_settings_sections( 'mi-sso-plugin' );
        submit_button( 'Guardar Cambios' );
        ?>
    </form>
</div>