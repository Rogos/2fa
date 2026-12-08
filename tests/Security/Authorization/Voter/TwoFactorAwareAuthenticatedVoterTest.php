<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\Authorization\Voter;

use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\Authorization\Voter\TwoFactorAwareAuthenticatedVoter;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

class TwoFactorAwareAuthenticatedVoterTest extends TestCase
{
    /**
     * @var MockObject&VoterInterface
     */
    private $decoratedVoter;

    /**
     * @var TwoFactorAwareAuthenticatedVoter
     */
    private $voter;

    protected function setUp(): void
    {
        $this->decoratedVoter = $this->createMock(VoterInterface::class);
        $this->voter = new TwoFactorAwareAuthenticatedVoter($this->decoratedVoter);
    }

    /**
     * @test
     */
    public function vote_isNotTwoFactorToken_returnResultFromDecoratedVoter(): void
    {
        $token = $this->createMock(TokenInterface::class);
        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with($token, null, [AuthenticatedVoter::IS_AUTHENTICATED])
            ->willReturn(VoterInterface::ACCESS_GRANTED);

        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED]));
    }

    /**
     * @test
     */
    public function vote_isTwoFactorTokenWithoutIsAuthenticated_returnResultFromDecoratedVoter(): void
    {
        $token = $this->createMock(TwoFactorTokenInterface::class);
        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with($token, null, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY])
            ->willReturn(VoterInterface::ACCESS_DENIED);

        $this->assertEquals(VoterInterface::ACCESS_DENIED, $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY]));
    }

    /**
     * @test
     */
    public function vote_isTwoFactorTokenWithIsAuthenticatedOnly_returnDeniedWithoutAskingDecoratedVoter(): void
    {
        $token = $this->createMock(TwoFactorTokenInterface::class);
        $this->decoratedVoter
            ->expects($this->never())
            ->method('vote');

        $this->assertEquals(VoterInterface::ACCESS_DENIED, $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED]));
    }

    /**
     * @test
     * @dataProvider provideDecoratedResultAndExpectedResult
     */
    public function vote_isTwoFactorTokenWithIsAuthenticatedAndOthers_askDecoratedVoterForOthersOnly(int $decoratedResult, int $expectedResult): void
    {
        $token = $this->createMock(TwoFactorTokenInterface::class);
        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with($token, null, [AuthenticatedVoter::IS_IMPERSONATOR])
            ->willReturn($decoratedResult);

        $attributes = [AuthenticatedVoter::IS_AUTHENTICATED, AuthenticatedVoter::IS_IMPERSONATOR];
        $this->assertEquals($expectedResult, $this->voter->vote($token, null, $attributes));
    }

    /**
     * @return array<array{int, int}>
     */
    public function provideDecoratedResultAndExpectedResult(): array
    {
        return [
            [VoterInterface::ACCESS_GRANTED, VoterInterface::ACCESS_GRANTED],
            [VoterInterface::ACCESS_DENIED, VoterInterface::ACCESS_DENIED],
            [VoterInterface::ACCESS_ABSTAIN, VoterInterface::ACCESS_DENIED],
        ];
    }
}
