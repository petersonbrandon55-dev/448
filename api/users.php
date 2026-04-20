<?php
// api/users.php
// GET
// Returns all registered users with their RSA public keys.
// The frontend fetches this list when composing a message so it can
// encrypt the AES session key for each selected recipient.

require_once '../config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$conn   = db();
$result = $conn->query(
    'SELECT id, username, public_key, created_at FROM users ORDER BY username ASC'
);

$users = [];
while ($row = $result->fetch_assoc()) {
    $users[] = [
        'id'         => (int) $row['id'],
        'username'   => $row['username'],
        'public_key' => $row['public_key'],
        'created_at' => $row['created_at'],
    ];
}

echo json_encode(['users' => $users]);
$conn->close();
