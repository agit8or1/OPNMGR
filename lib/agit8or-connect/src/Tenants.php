<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Tenant grants (PROTOCOL.md §8). A request names a tenant in the CALLER's namespace; the receiver resolves it
 * only through the grant table of the connection the token belongs to. Never falls back to the caller's id,
 * never looks it up in its own namespace, never consults another connection's grants.
 */
final class Tenants
{
    public const TENANT_ID_RE = '/^[A-Za-z0-9._:@-]{1,128}$/D';

    /**
     * @param callable $resolve fn(string $connectionId, string $remoteTenantId): ?array grant
     *        grant = ['connection_id', 'remote_tenant_id', 'local_tenant', 'scopes' => string[], 'active' => bool]
     */
    public static function authorize(callable $resolve, string $connectionId, mixed $remoteTenantId, string $scope, array $tokenScopes): array
    {
        if (!is_string($remoteTenantId) || !preg_match(self::TENANT_ID_RE, $remoteTenantId)) {
            throw new ConnectError(ConnectError::TENANT_NOT_GRANTED, 'tenant missing or malformed', 403);
        }
        if (!in_array($scope, $tokenScopes, true)) {
            throw new ConnectError(ConnectError::INSUFFICIENT_SCOPE, "token lacks {$scope}", 403);
        }
        $grant = $resolve($connectionId, $remoteTenantId);
        if (!is_array($grant) || empty($grant['active']) || ($grant['connection_id'] ?? null) !== $connectionId) {
            throw new ConnectError(ConnectError::TENANT_NOT_GRANTED, 'tenant not granted to this connection', 403);
        }
        if (!in_array($scope, $grant['scopes'] ?? [], true)) {
            throw new ConnectError(ConnectError::INSUFFICIENT_SCOPE, "{$scope} not granted for this tenant", 403);
        }
        return $grant;
    }
}
