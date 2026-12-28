<?php

/* The switch of the start script; as in a shell, the last assignment counts. */
function homeguard_enabled()
{
    $conf = @file_get_contents('/etc/rc.conf.d/homeguard');
    if ($conf === false) {
        return false;
    }

    preg_match_all('/^[ \t]*homeguard_enable=(["\']?)(\w*)\1[ \t]*(?:[;#].*)?$/m', $conf, $matches);

    return strcasecmp((string)end($matches[2]), 'YES') === 0;
}

/* Lists homeguard among the services of the OPNsense GUI. */
function homeguard_services()
{
    $services = [];

    $service = [
        'description' => gettext('Homeguard DNS filter'),
        'configd' => [
            'start' => ['homeguard start'],
            'restart' => ['homeguard restart'],
            'stop' => ['homeguard stop'],
        ],
        'name' => 'homeguard',
        'pidfile' => '/var/run/homeguard.pid',
    ];

    /*
     * With a service on port 53 the router uses 127.0.0.1 itself and announces itself as resolver over IPv6. Only while
     * enabled: installed alone, nothing answers there.
     */
    if (homeguard_enabled()) {
        $service['dns_ports'] = ['53'];
    }

    $services[] = $service;

    return $services;
}
