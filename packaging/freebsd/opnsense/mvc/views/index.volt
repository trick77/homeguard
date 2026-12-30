<script>
    $(document).ready(function () {
        mapDataToFormUI({'frm_settings': '/api/homeguard/settings/get'}).done(function () {
            updateServiceControlUI('homeguard');
        });

        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function () {
                const saved = new $.Deferred();
                saveFormToEndpoint('/api/homeguard/settings/set', 'frm_settings', saved.resolve, true, saved.reject);
                return saved;
            }
        });

        $('a.homeguard-ui').each(function () {
            const host = this.dataset.host || window.location.hostname;
            this.href = 'http://' + host + ':' + this.dataset.port + this.dataset.path;
        });
    });
</script>

<div class="content-box">
    {{ partial('layout_partials/base_form', ['fields': settingsForm, 'id': 'frm_settings']) }}
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/homeguard/service/reconfigure', 'data_service_widget': 'homeguard'}) }}

<div class="content-box __mt" style="padding: 15px;">
    <p>{{ lang._('Lists, devices, upstreams and notifications are set in the UI of homeguard itself.') }}</p>
{% if uiLocal %}
    <p>{{ lang._('It listens on the router only: open it through your reverse proxy.') }}</p>
{% elseif uiPort != '' %}
    <p>
        <a class="btn btn-default homeguard-ui" data-host="{{ uiHost }}" data-port="{{ uiPort }}" data-path="/" target="_blank" rel="noopener">
            <i class="fa fa-external-link fa-fw"></i> {{ lang._('Open homeguard') }}
        </a>
        <a class="btn btn-default homeguard-ui" data-host="{{ uiHost }}" data-port="{{ uiPort }}" data-path="/settings?tab=system" target="_blank" rel="noopener">
            <i class="fa fa-download fa-fw"></i> {{ lang._('Back up or restore') }}
        </a>
    </p>
{% else %}
    <p>{{ lang._('Its address is BACKEND_ADDR in /usr/local/etc/homeguard/homeguard.env.') }}</p>
{% endif %}
    <p class="text-muted">{{ lang._('A backup of the OPNsense configuration holds nothing of homeguard. Download its own under Settings > System there, and keep a copy of /usr/local/etc/homeguard/homeguard.env: without its key the stored notification channels cannot be read.') }}</p>
</div>
