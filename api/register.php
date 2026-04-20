<?php
// api/register.php
// POST {username, public_key}
// Creates a new user and persists their RSA public key.
// The private key is NEVER sent here; it stays in the browser.

require_once '../config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$body = json_decode(file_get_contents('php://input'), true);

$username   = trim($body['username']   ?? '');
$public_key = trim($body['public_key'] ?? '');

if ($username === '' || $public_key === '') {
    http_response_code(400);
    echo json_encode(['error' => 'username and public_key are required']);
    exit;
}

// Usernames: 3–30 alphanumeric/underscore characters
if (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username)) {
    http_response_code(400);
    echo json_encode(['error' => 'Username must be 3–30 alphanumeric characters or underscores']);
    exit;
}

// Sanity-check: public key should be a non-trivial base64 string
if (!preg_match('/^[A-Za-z0-9+\/=]+$/', $public_key) || strlen($public_key) < 100) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid public key format']);
    exit;
}

$conn = db();
$stmt = $conn->prepare('INSERT INTO users (username, public_key) VALUES (?, ?)');
$stmt->bind_param('ss', $username, $public_key);

if ($stmt->execute()) {
    echo json_encode([
        'success'  => true,
        'user_id'  => (int) $conn->insert_id,
        'username' => $username,
    ]);
} else {
    if ($conn->errno === 1062) {
        http_response_code(409);
        echo json_encode(['error' => 'Username is already taken']);
    } else {
        http_response_code(500);
        echo json_encode(['error' => 'Registration failed']);
    }
}

$stmt->close();
$conn->close();
