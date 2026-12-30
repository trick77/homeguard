<?php

namespace OPNsense\Homeguard;

use OPNsense\Core\Backend;

/* Services > Homeguard: the switch. Everything else is set in homeguard's own UI, which the page links to. */
class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        /* Through configd: the env file holds the secret key and only root reads it. */
        $address = trim((string)(new Backend())->configdRun('homeguard address'));

        /* host:port, [host]:port or :port; anything else gets no link. */
        $host = $port = '';
        if (preg_match('/^(\[[0-9a-f:.]+\]|[a-z0-9.-]*):([0-9]{1,5})$/i', $address, $matches)) {
            [, $host, $port] = $matches;
        }

        $this->view->uiLocal = preg_match('/^(127\.[0-9.]+|\[::1\]|localhost)$/i', $host) === 1;
        /* Empty is every interface: the browser then takes the name it reached the router by. */
        $this->view->uiHost = in_array($host, ['0.0.0.0', '[::]'], true) ? '' : $host;
        $this->view->uiPort = $port;
        $this->view->settingsForm = $this->getForm('settings');
        $this->view->pick('OPNsense/Homeguard/index');
    }
}
