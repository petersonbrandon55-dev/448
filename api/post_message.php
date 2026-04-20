<?php
// api/post_message.php
// POST {sender_id, content_encrypted, iv, key_bundle}
//
// key_bundle is an array of objects:
//   { recipient_id: int, encrypted_key: string }
//
// The server stores the AES-encrypted body and the per-recipient
// RSA-wrapped AES keys. It never sees the plaintext.

require_once '../config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$body = json_decode(file_get_contents('php://input'), true);

$sender_id         = filter_var($body['sender_id']         ?? null, FILTER_VALIDATE_INT);
$content_encrypted = trim($body['content_encrypted'] ?? '');
$iv                = trim($body['iv']                ?? '');
$key_bundle        = $body['key_bundle'] ?? null;

if (!$sender_id || $sender_id <= 0) {
    http_response_code(400);
    echo json_encode(['error' => 'Valid sender_id is required']);
    exit;
}

if ($content_encrypted === '' || $iv === '') {
    http_response_code(400);
    echo json_encode(['error' => 'content_encrypted and iv are required']);
    exit;
}

if (!is_array($key_bundle) || count($key_bundle) === 0) {
    http_response_code(400);
    echo json_encode(['error' => 'key_bundle must be a non-empty array']);
    exit;
}

// Validate each entry in the key bundle
foreach ($key_bundle as $entry) {
    $rid = filter_var($entry['recipient_id'] ?? null, FILTER_VALIDATE_INT);
    if (!$rid || $rid <= 0 || empty($entry['encrypted_key'])) {
        http_response_code(400);
        echo json_encode(['error' => 'Each key_bundle entry needs a valid recipient_id and encrypted_key']);
        exit;
    }
}

$conn = db();

// Insert the encrypted message body
$stmt = $conn->prepare(
    'INSERT INTO messages (sender_id, content_encrypted, iv) VALUES (?, ?, ?)'
);
$stmt->bind_param('iss', $sender_id, $content_encrypted, $iv);

if (!$stmt->execute()) {
    http_response_code(500);
    echo json_encode(['error' => 'Failed to store message']);
    $stmt->close();
    $conn->close();
    exit;
}

$message_id = (int) $conn->insert_id;
$stmt->close();

// Insert one row per recipient into message_keys
$key_stmt = $conn->prepare(
    'INSERT IGNORE INTO message_keys (message_id, recipient_id, encrypted_key) VALUES (?, ?, ?)'
);

foreach ($key_bundle as $entry) {
    $recipient_id  = (int) $entry['recipient_id'];
    $encrypted_key = $entry['encrypted_key'];
    $key_stmt->bind_param('iis', $message_id, $recipient_id, $encrypted_key);
    $key_stmt->execute();
}

$key_stmt->close();
$conn->close();

echo json_encode(['success' => true, 'message_id' => $message_id]);
