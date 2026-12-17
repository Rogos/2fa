<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google;

use ParagonIE\ConstantTime\Base32;
use Scheb\TwoFactorBundle\Model\Google\TwoFactorInterface;

/**
 * @final
 */
class GoogleAuthenticator implements GoogleAuthenticatorInterface
{
    /**
     * @var GoogleTotpFactory
     */
    private $totpFactory;

    /**
     * @var int
     */
    private $window;

    public function __construct(GoogleTotpFactory $totpFactory, int $window)
    {
        $this->totpFactory = $totpFactory;
        $this->window = $window;
    }

    public function checkCode(TwoFactorInterface $user, string $code): bool
    {
        // Strip any user added whitespace
        $code = preg_replace('/\s+/', '', $code) ?? $code;

        $totp = $this->totpFactory->createTotpForUser($user);
        $now = time();
        // otphp 11 takes the tolerance as leeway in seconds below one period, so the window of whole periods is checked here
        for ($step = -$this->window; $step <= $this->window; ++$step) {
            if ($totp->verify($code, $now + $step * $totp->getPeriod())) {
                return true;
            }
        }

        return false;
    }

    public function getQRContent(TwoFactorInterface $user): string
    {
        return $this->totpFactory->createTotpForUser($user)->getProvisioningUri();
    }

    public function generateSecret(): string
    {
        return Base32::encodeUpperUnpadded(random_bytes(32));
    }
}
