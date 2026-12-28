<?php

/* Lists homeguard among the services of the OPNsense GUI. */
function homeguard_services()
{
    $services = [];

    $services[] = [
        'description' => gettext('Homeguard DNS filter'),
        'configd' => [
            'start' => ['homeguard start'],
            'restart' => ['homeguard restart'],
            'stop' => ['homeguard stop'],
        ],
        'name' => 'homeguard',
        'pidfile' => '/var/run/homeguard.pid',
        /* With a service on port 53 the router uses 127.0.0.1 itself and announces itself as resolver over IPv6. */
        'dns_ports' => ['53'],
    ];

    return $services;
}
