<?php

namespace OPNsense\Homeguard\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/* The one setting, read from and written to the start script's file. No model: see control.sh. */
class SettingsController extends ApiControllerBase
{
    private function enabled(): bool
    {
        return trim((string)(new Backend())->configdRun('homeguard enabled')) === 'yes';
    }

    public function getAction()
    {
        return ['homeguard' => ['enabled' => $this->enabled() ? '1' : '0']];
    }

    public function setAction()
    {
        $wanted = $this->request->isPost() ? ($this->request->getPost('homeguard')['enabled'] ?? null) : null;
        if ($wanted !== '0' && $wanted !== '1') {
            return ['result' => 'failed'];
        }
        if ($this->enabled() === ($wanted === '1')) {
            return ['result' => 'saved'];
        }

        $backend = new Backend();
        if (trim((string)$backend->configdRun($wanted === '1' ? 'homeguard enable' : 'homeguard disable')) !== 'OK') {
            return [
                'result' => 'failed',
                'validations' => ['homeguard.enabled' => gettext('Could not be saved, see System > Log Files > Backend.')],
            ];
        }

        /* Both name this router as resolver only while something is enabled on port 53 (homeguard.inc). */
        $backend->configdRun('dns reload');
        $backend->configdRun('radvd configure');

        return ['result' => 'saved'];
    }
}
