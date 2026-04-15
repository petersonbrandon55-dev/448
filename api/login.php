<?php
// api/login.php
// POST {username}
// Verifies the user exists and returns their id + public key.
// No passwords — authentication is purely possession of the private key
// (which is proven client-side by being able to decrypt messages).

require_once '../config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$body     = json_decode(file_get_contents('php://input'), true);
$username = trim($body['username'] ?? '');

if ($username === '') {
    http_response_code(400);
    echo json_encode(['error' => 'username is required']);
    exit;
}

$conn = db();
$stmt = $conn->prepare('SELECT id, username, public_key FROM users WHERE username = ?');
$stmt->bind_param('s', $username);
$stmt->execute();
$result = $stmt->get_result();

if ($row = $result->fetch_assoc()) {
    echo json_encode([
        'success' => true,
        'user'    => [
            'id'         => (int) $row['id'],
            'username'   => $row['username'],
            'public_key' => $row['public_key'],
        ],
    ]);
} else {
    http_response_code(404);
    echo json_encode(['error' => 'User not found']);
}

$stmt->close();
$conn->close();
