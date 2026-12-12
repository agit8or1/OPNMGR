<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** use_dpop_nonce (401): answer with the DPoP-Nonce header set to $nonce and let the client retry once. */
final class DpopNonceRequired extends ConnectError
{
    public function __construct(public readonly string $nonce)
    {
        parent::__construct(Extensions::USE_DPOP_NONCE, 'a fresh DPoP nonce is required', 401);
    }
}
