<?php

namespace OPNsense\Homeguard\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceName = 'homeguard';

    protected function serviceEnabled()
    {
        return trim((string)(new Backend())->configdRun('homeguard enabled')) === 'yes';
    }

    /* The page only switches on and off: applying it unchanged must not cost the home a restart of its DNS. */
    protected function reconfigureForceRestart()
    {
        return false;
    }

    /* A start says OK even when homeguard gives up at once, on a taken port 53 for example. */
    public function reconfigureAction()
    {
        $result = parent::reconfigureAction();
        if ($result['status'] === 'ok' && $this->serviceEnabled()) {
            if (trim((string)(new Backend())->configdRun('homeguard check')) !== 'OK') {
                return [
                    'status' => 'failed',
                    'status_msg' => gettext(
                        'Homeguard is enabled but does not answer. The reason is in System > Log Files > General: ' .
                        'port 53 or an address may be taken or missing, or a value in homeguard.env is wrong.'
                    ),
                ];
            }
        }

        return $result;
    }
}
