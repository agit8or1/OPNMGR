<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('customer.view');

if (!isset($_GET['id'])) {
    http_response_code(400);
    exit;
}

$customerId = (int)$_GET['id'];
// Another customer's record answers like a missing one (403 would confirm it exists).
if (!scope_can_customer($customerId)) {
    http_response_code(404);
    exit;
}

try {
    $stmt = db()->prepare("SELECT * FROM customers WHERE id = ?");
    $stmt->execute([$customerId]);
    $customer = $stmt->fetch(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    $customer = null;
}

if (!$customer) {
    http_response_code(404);
    exit;
}

header('Content-Type: application/json');
echo json_encode($customer);
?>