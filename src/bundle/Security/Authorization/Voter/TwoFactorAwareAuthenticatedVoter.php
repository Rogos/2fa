<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\Authorization\Voter;

use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * Decorates Symfony's AuthenticatedVoter, to make sure a user in the "2fa in progress" phase is not granted
 * IS_AUTHENTICATED. The trust resolver has to keep considering such a token "authenticated", otherwise it would not be
 * persisted in the session, so the attribute is denied on the voter level.
 *
 * @final
 */
class TwoFactorAwareAuthenticatedVoter implements CacheableVoterInterface
{
    public function __construct(private readonly VoterInterface $decoratedVoter)
    {
    }

    public function vote(TokenInterface $token, $subject, array $attributes): int
    {
        if (!$token instanceof TwoFactorTokenInterface || !\in_array(AuthenticatedVoter::IS_AUTHENTICATED, $attributes, true)) {
            return $this->decoratedVoter->vote($token, $subject, $attributes);
        }

        $otherAttributes = array_values(array_filter($attributes, static fn ($attribute) => AuthenticatedVoter::IS_AUTHENTICATED !== $attribute));
        if (!$otherAttributes) {
            return VoterInterface::ACCESS_DENIED;
        }

        $result = $this->decoratedVoter->vote($token, $subject, $otherAttributes);

        // IS_AUTHENTICATED is a supported attribute and it was not granted, so the voter must not abstain
        return VoterInterface::ACCESS_ABSTAIN === $result ? VoterInterface::ACCESS_DENIED : $result;
    }

    public function supportsAttribute(string $attribute): bool
    {
        return !$this->decoratedVoter instanceof CacheableVoterInterface || $this->decoratedVoter->supportsAttribute($attribute);
    }

    public function supportsType(string $subjectType): bool
    {
        return !$this->decoratedVoter instanceof CacheableVoterInterface || $this->decoratedVoter->supportsType($subjectType);
    }
}
