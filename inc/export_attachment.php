<?php
/** Fixed download formats only. Callers must authorize and scope the data first. */
function report_attachment_type(string $filename): string
{
    if (!preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]*\.(json|csv)\z/', $filename, $matches)) {
        throw new InvalidArgumentException('Invalid report filename');
    }
    return $matches[1] === 'csv' ? 'text/csv' : 'application/json';
}

function report_attachment_json(array $data): string
{
    return json_encode($data, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
        | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
}

/** CSV bodies must come from the report's CSV serializer. */
function send_report_attachment(string $filename, string $body): void
{
    $type = report_attachment_type($filename);
    header('Content-Type: ' . $type . '; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, max-age=0');
    echo $body;
}
