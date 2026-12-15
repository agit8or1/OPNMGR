<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireAdmin();

if (!isset($_GET['id'])) {
    http_response_code(400);
    exit;
}

$userId = $_GET['id'];
$user = getUserById($userId);

if (!$user) {
    http_response_code(404);
    exit;
}

header('Content-Type: application/json');
// The edit form's fields only: never the password hash, the second-factor secret or counter, recovery codes or the
// session version (the whole row used to be returned minus the password).
echo json_encode(array_intersect_key($user, array_flip(['id', 'username', 'first_name', 'last_name', 'email', 'role',
    'is_active', 'created_at', 'last_login'])));
?>
