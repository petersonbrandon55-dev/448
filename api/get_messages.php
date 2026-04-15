<?php
// api/get_messages.php
// GET ?user_id=<int>
//
// Returns all messages on the board (bulletin-board style — everyone
// sees every post).  For each message, if the requesting user is one of
// the intended recipients, their RSA-wrapped AES key is included so the
// browser can decrypt the content.  Otherwise encrypted_key is null and
// the client displays a "locked" placeholder.

require_once '../config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$user_id = filter_var($_GET['user_id'] ?? null, FILTER_VALIDATE_INT);

if (!$user_id || $user_id <= 0) {
    http_response_code(400);
    echo json_encode(['error' => 'Valid user_id is required']);
    exit;
}

$conn = db();

// LEFT JOIN so that every message is returned.
// mk.encrypted_key will be NULL for messages the requesting user
// was not addressed — the client shows those as locked.
$sql = '
    SELECT
        m.id,
        m.content_encrypted,
        m.iv,
        m.created_at,
        u.id         AS sender_id,
        u.username   AS sender_username,
        mk.encrypted_key
    FROM      messages     m
    JOIN      users        u  ON u.id = m.sender_id
    LEFT JOIN message_keys mk ON mk.message_id = m.id
                              AND mk.recipient_id = ?
    ORDER BY m.created_at DESC
    LIMIT 100
';

$stmt = $conn->prepare($sql);
$stmt->bind_param('i', $user_id);
$stmt->execute();
$result = $stmt->get_result();

$messages = [];
while ($row = $result->fetch_assoc()) {
    $messages[] = [
        'id'                => (int) $row['id'],
        'content_encrypted' => $row['content_encrypted'],
        'iv'                => $row['iv'],
        'created_at'        => $row['created_at'],
        'sender_id'         => (int) $row['sender_id'],
        'sender_username'   => $row['sender_username'],
        'encrypted_key'     => $row['encrypted_key'], // null if not a recipient
    ];
}

echo json_encode(['messages' => $messages]);
$stmt->close();
$conn->close();
