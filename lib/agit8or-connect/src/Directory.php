<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** customer-directory/1. Only supply rows explicitly shared with this authenticated peer. */
final class Directory
{
    public static function directory(array $negotiated, array $scopes, mixed $shared): array
    {
        if (($negotiated['customer-directory'] ?? null) !== 1 || !in_array('customers:discover', $scopes, true)) {
            throw new ConnectError('insufficient_scope', 'customer directory unavailable', 403);
        }
        if (!is_array($shared) || !array_is_list($shared) || count($shared) > 500) {
            throw new ConnectError('invalid_request', 'expected at most 500 customers');
        }
        $seen = $customers = [];
        foreach ($shared as $row) {
            if (!is_array($row)) {
                throw new ConnectError('invalid_request', 'invalid customer');
            }
            foreach (['id','label'] as $field) {
                $v = $row[$field] ?? null;
                if (!is_string($v) || trim($v, ' ') === '' || mb_strlen($v, 'UTF-8') > ($field === 'id' ? 128 : 200) ||
                    preg_match('/[\x00-\x1f\x7f]/u', $v) !== 0) {
                    throw new ConnectError('invalid_request', 'invalid customer field');
                }
            }
            if (isset($seen[$row['id']])) {
                throw new ConnectError('invalid_request', 'duplicate customer id');
            }
            $seen[$row['id']] = true;
            $customers[] = ['id' => $row['id'], 'label' => $row['label']];
        }
        return ['customers' => $customers];
    }

    public static function preview(array $b, array $response, callable $lookup): array
    {
        $scope = [$b['owner_id'] ?? null, $b['connection_id'] ?? null, $b['peer_installation'] ?? null];
        foreach ($scope as $v) {
            if (($b['active'] ?? null) !== true || !is_string($v) || $v === '') {
                throw new ConnectError('invalid_request', 'inactive customer connection', 403);
            }
        }
        $rows = self::directory($b['negotiated'], $b['scopes'], $response['customers'] ?? null);
        $plan = [];
        foreach ($rows['customers'] as $row) {
            $key = Bytes::sha256Hex(Json::canonical([...$scope, $row['id']]));
            $link = $lookup($key);
            $action = 'new';
            if ($link !== null) {
                $action = $row['label'] === $link['local_label'] ? 'unchanged' :
                    ($link['local_label'] === $link['last_label'] ? 'rename' : 'conflict');
            }
            $review = Bytes::sha256Hex(Json::canonical([$key, $row['label'], $link]));
            $plan[] = $row + ['local_id' => $link['local_id'] ?? null] + compact('key', 'action', 'review');
        }
        return $plan;
    }

    /** Run under host lock. The callback must persist both customer and link in one transaction. */
    public static function applyCustomer(array $b, array $response, callable $lookup, array $decision, callable $write): string
    {
        $action = $decision['action'] ?? null;
        if ($action === 'skip') {
            return 'skipped';
        }
        foreach (self::preview($b, $response, $lookup) as $row) {
            if ($row['review'] !== ($decision['review'] ?? null)) {
                continue;
            }
            $target = $action === 'link' ? ($decision['local_id'] ?? null) : $row['local_id'];
            if (($row['action'] === 'new' && ($action === 'create' ||
                ($action === 'link' && is_string($target) && $target !== ''))) ||
                ($row['action'] === 'rename' && $action === 'rename' && is_string($target) && $target !== '')) {
                $write($action, $row, $target);
                return 'applied';
            }
        }
        throw new ConnectError('conflict', 'refresh customer preview', 409);
    }
}
