<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Provider\Google;

use OTPHP\TOTP;
use OTPHP\TOTPInterface;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Model\Google\TwoFactorInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleAuthenticator;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleTotpFactory;
use Scheb\TwoFactorBundle\Tests\TestCase;

class GoogleAuthenticatorTest extends TestCase
{
    /**
     * @var MockObject|TwoFactorInterface
     */
    private $user;

    /**
     * @var MockObject|GoogleTotpFactory
     */
    private $totpFactory;

    /**
     * @var MockObject|TOTP
     */
    private $totp;

    /**
     * @var GoogleAuthenticator
     */
    private $authenticator;

    protected function setUp(): void
    {
        $this->user = $this->createMock(TwoFactorInterface::class);
        $this->totp = $this->createMock(TOTPInterface::class);
        $this->totp
            ->expects($this->any())
            ->method('getPeriod')
            ->willReturn(30);

        $this->totpFactory = $this->createMock(GoogleTotpFactory::class);
        $this->totpFactory
            ->expects($this->any())
            ->method('createTotpForUser')
            ->with($this->user)
            ->willReturn($this->totp);

        $this->authenticator = new GoogleAuthenticator($this->totpFactory, 1);
    }

    /**
     * @test
     * @dataProvider provideCheckCodeData
     */
    public function checkCode_validateCode_returnBoolean($code, $expectedReturnValue): void
    {
        $this->totp
            ->expects($this->atLeastOnce())
            ->method('verify')
            ->with($code)
            ->willReturn($expectedReturnValue);

        $returnValue = $this->authenticator->checkCode($this->user, $code);
        $this->assertEquals($expectedReturnValue, $returnValue);
    }

    public function provideCheckCodeData(): array
    {
        return [
            ['validCode', true],
            ['invalidCode', false],
        ];
    }

    /**
     * @test
     */
    public function checkCode_invalidCode_checkWholeWindowOfPeriods(): void
    {
        $timestamps = [];
        $this->totp
            ->expects($this->any())
            ->method('verify')
            ->willReturnCallback(function ($code, $timestamp) use (&$timestamps) {
                $timestamps[] = $timestamp;

                return false;
            });

        $this->authenticator->checkCode($this->user, '123456');

        $this->assertCount(3, $timestamps);
        $this->assertSame([30, 30], [$timestamps[1] - $timestamps[0], $timestamps[2] - $timestamps[1]]);
    }

    /**
     * @test
     */
    public function checkCode_codeWithWhitespace_stripWhitespaceBeforeCheck(): void
    {
        $this->totp
            ->expects($this->once())
            ->method('verify')
            ->with('123456')
            ->willReturn(true);

        $this->authenticator->checkCode($this->user, " 123\t4\n56\r ");
    }

    /**
     * @test
     */
    public function getQRContent_getContentForQrCode_returnUri(): void
    {
        $this->totp
            ->expects($this->once())
            ->method('getProvisioningUri')
            ->willReturn('QRCodeContent');

        $returnValue = $this->authenticator->getQRContent($this->user);
        $this->assertEquals('QRCodeContent', $returnValue);
    }

    /**
     * @test
     */
    public function generateSecret_getRandomSecretCode_returnString(): void
    {
        $returnValue = $this->authenticator->generateSecret();
        $this->assertEquals(52, \strlen($returnValue));
    }
}
