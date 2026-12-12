<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Every refusal raises ConnectError with a stable machine `code` (PROTOCOL.md §13), the HTTP status a server
 * should answer with, and a message that is safe to show and to log: it never contains a token, a key, a pairing
 * code or a signature. Same codes as the Python and TypeScript SDKs.
 */
class ConnectError extends \RuntimeException
{
    public const INVALID_REQUEST = 'invalid_request';
    public const INVALID_CLIENT = 'invalid_client';
    public const INVALID_GRANT = 'invalid_grant';
    public const INVALID_SCOPE = 'invalid_scope';
    public const INVALID_TOKEN = 'invalid_token';
    public const INVALID_DPOP = 'invalid_dpop_proof';
    public const INSUFFICIENT_SCOPE = 'insufficient_scope';
    public const TENANT_NOT_GRANTED = 'tenant_not_granted';
    public const REPLAYED = 'replayed';
    public const EXPIRED = 'expired';
    public const INVALID_SIGNATURE = 'invalid_signature';
    public const INVALID_PAIRING_CODE = 'invalid_pairing_code';
    public const PAIRING_LOCKED = 'pairing_locked';
    public const RATE_LIMITED = 'rate_limited';
    public const CONNECTION_INACTIVE = 'connection_inactive';
    public const KILL_SWITCH = 'kill_switch';
    public const UNSUPPORTED_VERSION = 'unsupported_version';
    public const TOO_LARGE = 'too_large';
    public const BLOCKED_DESTINATION = 'blocked_destination';
    public const TRANSPORT = 'transport_error';
    public const SOURCE_NOT_AUTHORISED = 'source_not_authorised';
    public const ACTION_APPROVAL_REQUIRED = 'action_approval_required';
    public const INVITATION_EXPIRED = 'invitation_expired';
    public const INVITATION_USED = 'invitation_used';
    public const WRONG_AUDIENCE = 'wrong_audience';
    public const WRONG_ATTEMPT = 'wrong_attempt';
    public const INVALID_BASE = 'invalid_base';
    public const INVALID_REDIRECT_URI = 'invalid_redirect_uri';
    public const INVALID_EGRESS = 'invalid_egress';
    public const DESTINATION_MISMATCH = 'destination_mismatch';
    public const IDENTITY_MISMATCH = 'identity_mismatch';
    public const KEY_MISMATCH = 'key_mismatch';
    public const CODE_EXPIRED = 'code_expired';
    public const CODE_USED = 'code_used';
    public const PKCE_MISMATCH = 'pkce_mismatch';
    public const DOWNGRADE_DETECTED = 'downgrade_detected';
    public const EXTENSION_NOT_NEGOTIATED = 'extension_not_negotiated';
    public const ACCESS_DENIED = 'access_denied';
    public const STATE_MISMATCH = 'state_mismatch';

    public readonly string $errorCode;
    public readonly int $status;
    public readonly string $safeMessage;

    public function __construct(string $code, string $message = '', int $status = 400)
    {
        parent::__construct($message !== '' ? "{$code}: {$message}" : $code);
        $this->errorCode = $code;
        $this->safeMessage = $message !== '' ? $message : $code;
        $this->status = $status;
    }

    /** The protocol's error body. */
    public function asArray(string $correlationId = ''): array
    {
        $e = ['code' => $this->errorCode, 'message' => $this->safeMessage];
        if ($correlationId !== '') {
            $e['correlation_id'] = $correlationId;
        }
        return ['error' => $e];
    }
}
