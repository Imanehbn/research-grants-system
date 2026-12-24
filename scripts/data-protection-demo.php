<?php
declare(strict_types=1);
// Phase 6 - sensitive data protection: BEFORE and AFTER, measured.
//
// Standalone lab script: it needs no database and no real secret. It builds two small in-memory "tables"
// with the same fake data. The first one stores data the naive way (plaintext password, MD5 password,
// plaintext review comment). The second one stores it the way the application does (Argon2id and the real
// App\Security\FieldCipher). It then plays the attacker who has stolen a dump of each table.
//
// Run it inside the web container of the lab (the source tree is mounted read-only):
//   docker compose exec -T web php /srv/grants/scripts/data-protection-demo.php
// Output goes to docs/evidence/data-protection.txt (scripts/evidence.sh or by hand).
if (PHP_SAPI !== 'cli') { exit(2); }
require __DIR__ . '/../src/Security/FieldCipher.php';

use App\Security\FieldCipher;

$out = static function (string $s = ''): void { echo $s, "\n"; };
$fails = 0;
$check = static function (string $what, bool $ok) use (&$fails, $out): void {
    if (!$ok) { $fails++; }
    $out(sprintf('%s  %s', $ok ? 'PASS' : 'FAIL', $what));
};

// ---- fake data (nothing here belongs to a real person) -------------------------------------------------
$users = [
    ['id' => 1, 'email' => 'user1@lab.example', 'password' => 'sunshine1'],
    ['id' => 2, 'email' => 'user2@lab.example', 'password' => 'Winter2026!'],
    ['id' => 3, 'email' => 'user3@lab.example', 'password' => 'qwerty123'],
];
$comments = [
    42 => 'Strong method, but the budget for the second year is inflated and the PI has a conflict of interest.',
    43 => 'Weak statistics. I would not fund this. Please keep my name out of the feedback.',
];
// A small dictionary such as an attacker would try first. Two of the three passwords are in it.
$dictionary = ['123456', 'password', 'qwerty123', 'letmein', 'sunshine1', 'iloveyou', 'admin123', 'welcome1', 'monkey12', 'dragon99'];

$out('DATA PROTECTION LAB - ' . gmdate('Y-m-d\TH:i:s\Z') . ' - PHP ' . PHP_VERSION . ', libsodium ' . SODIUM_LIBRARY_VERSION);
$out('All data below is fabricated. The cipher is the real application class, with a throw-away key.');

// =========================================================================================================
$out();
$out('== 1. BEFORE: what a stolen dump looks like when data is stored the naive way');
$out('   users(id, email, password)                         -- plaintext');
foreach ($users as $u) { $out(sprintf('   %d | %-18s | %s', $u['id'], $u['email'], $u['password'])); }
$out('   users(id, email, password_md5)                     -- fast unsalted hash');
$md5 = [];
foreach ($users as $u) { $md5[$u['id']] = md5($u['password']); $out(sprintf('   %d | %-18s | %s', $u['id'], $u['email'], $md5[$u['id']])); }
$out('   reviews(id, comments)                              -- plaintext');
foreach ($comments as $id => $c) { $out(sprintf('   %d | %s', $id, $c)); }

$cracked = 0;
$t0 = hrtime(true);
foreach ($md5 as $id => $h) {
    foreach ($dictionary as $guess) { if (hash_equals($h, md5($guess))) { $cracked++; break; } }
}
$out(sprintf('   attacker, dictionary of %d words against the MD5 column: %d of %d passwords recovered in %.3f ms',
    count($dictionary), $cracked, count($users), (hrtime(true) - $t0) / 1e6));
$out('   plaintext password column: 3 of 3 readable with no effort; plaintext comments: 2 of 2 readable.');
$check('BEFORE: plaintext and MD5 storage lose the passwords (as expected for an insecure baseline)', $cracked === 2);

// =========================================================================================================
$out();
$out('== 2. AFTER: passwords as Argon2id (the call used by App\\Auth\\Authenticator::hash)');
$hashes = [];
foreach ($users as $u) {
    $hashes[$u['id']] = password_hash($u['password'], PASSWORD_ARGON2ID);
    $out(sprintf('   %d | %-18s | %s', $u['id'], $u['email'], $hashes[$u['id']]));
}
$check('AFTER: the stored value is an Argon2id PHC string, not the password', str_starts_with($hashes[1], '$argon2id$'));
$check('AFTER: the same password hashed twice gives different values (random salt)', password_hash('sunshine1', PASSWORD_ARGON2ID) !== $hashes[1]);
$check('AFTER: the right password verifies, a wrong one does not', password_verify('sunshine1', $hashes[1]) && !password_verify('sunshine2', $hashes[1]));
$info = password_get_info($hashes[1]);
$out(sprintf('   cost parameters: memory %d KiB, iterations %d, threads %d', $info['options']['memory_cost'], $info['options']['time_cost'], $info['options']['threads']));

$cracked = 0;
$tries = 0;
$t0 = hrtime(true);
foreach ($hashes as $h) {
    foreach ($dictionary as $guess) { $tries++; if (password_verify($guess, $h)) { $cracked++; break; } }
}
$ms = (hrtime(true) - $t0) / 1e6;
$out(sprintf('   same dictionary against Argon2id: %d of %d recovered, %d hash computations, %.0f ms', $cracked, count($users), $tries, $ms));
$out('   Two weak passwords still fall to a dictionary: hashing slows an attacker down, it cannot rescue a guessable password.');
$out('   That is why the application also throttles online guessing (findings F02 and F04) and offers a second factor.');

// ---- cost of one guess, measured on this machine --------------------------------------------------------
$out();
$out('== 3. Cost of one password guess for each storage method (measured here, single thread)');
$rate = static function (callable $f, int $n): float {
    $t0 = hrtime(true);
    for ($i = 0; $i < $n; $i++) { $f($i); }
    return $n / ((hrtime(true) - $t0) / 1e9);
};
$rMd5 = $rate(static fn ($i) => md5("guess$i"), 2_000_000);
$rSha = $rate(static fn ($i) => hash('sha256', "guess$i"), 2_000_000);
$rArg = $rate(static fn ($i) => password_verify("guess$i", $hashes[1]), 20);
$out(sprintf('   MD5            %14.0f guesses / second', $rMd5));
$out(sprintf('   SHA-256        %14.0f guesses / second', $rSha));
$out(sprintf('   Argon2id       %14.1f guesses / second   (about %.0fx slower than MD5)', $rArg, $rMd5 / $rArg));
$out('   Space of 8 lowercase letters (2.09e11 candidates), one thread:');
foreach (['MD5' => $rMd5, 'SHA-256' => $rSha, 'Argon2id' => $rArg] as $name => $r) {
    $s = 26 ** 8 / $r;
    $out(sprintf('     %-9s %s', $name, $s < 3600 ? sprintf('%.1f minutes', $s / 60) : ($s < 86400 * 2 ? sprintf('%.1f hours', $s / 3600) : ($s < 86400 * 365 ? sprintf('%.0f days', $s / 86400) : sprintf('%.0f years', $s / 86400 / 365)))));
}
$out('JSON ' . json_encode(['md5' => round($rMd5), 'sha256' => round($rSha), 'argon2id' => round($rArg, 2)]));
$check('AFTER: Argon2id is at least 1000 times slower per guess than MD5', $rMd5 / $rArg > 1000);

// =========================================================================================================
$out();
$out('== 4. AFTER: review comments encrypted before they reach the database (App\\Security\\FieldCipher)');
$keyfile = tempnam(sys_get_temp_dir(), 'dpk');
file_put_contents($keyfile, 'k1:' . base64_encode(random_bytes(32)) . "\n");
chmod($keyfile, 0600);
$cipher = FieldCipher::fromKeyFile($keyfile);
$stored = [];
foreach ($comments as $id => $c) { $stored[$id] = $cipher->encrypt($c, "reviews.comments:$id"); }
$out('   reviews(id, comments_enc)                          -- what the database, a dump or a DBA now sees');
foreach ($stored as $id => $s) { $out(sprintf('   %d | %s', $id, strlen($s) > 100 ? substr($s, 0, 100) . '...' : $s)); }

$check('AFTER: the dump contains no readable fragment of any comment', array_reduce(array_keys($comments), static fn ($ok, $id) =>
    $ok && !str_contains($stored[$id], 'budget') && !str_contains($stored[$id], 'statistics'), true));
$check('AFTER: the legitimate reader recovers the exact text', $cipher->decrypt($stored[42], 'reviews.comments:42') === $comments[42]);
$check('AFTER: encrypting the same text twice gives different ciphertext (random nonce)',
    $cipher->encrypt($comments[42], 'reviews.comments:42') !== $stored[42]);

$expect = static function (string $what, callable $f) use ($check): void {
    try { $f(); $check($what, false); } catch (RuntimeException $e) { $check($what . ' -> ' . $e->getMessage(), true); }
};
$expect('Attack: copy the ciphertext of comment 42 onto row 43 (swap attack) is refused', fn () => $cipher->decrypt($stored[42], 'reviews.comments:43'));
$flipped = $stored[42];
$flipped[strlen($flipped) - 6] = $flipped[strlen($flipped) - 6] === 'A' ? 'B' : 'A';
$expect('Attack: flip one character of the stored value (tampering) is refused', fn () => $cipher->decrypt($flipped, 'reviews.comments:42'));
$expect('Attack: relabel the value with another key id in the header is refused', fn () => $cipher->decrypt(preg_replace('/^v2:k1:/', 'v2:k9:', $stored[42]), 'reviews.comments:42'));
$otherKey = tempnam(sys_get_temp_dir(), 'dpk');
file_put_contents($otherKey, 'k1:' . base64_encode(random_bytes(32)) . "\n");
$expect('Attack: decrypt with a different key (database stolen, key not) is refused', fn () => FieldCipher::fromKeyFile($otherKey)->decrypt($stored[42], 'reviews.comments:42'));

// ---- key rotation -----------------------------------------------------------------------------------------
file_put_contents($keyfile, 'k2:' . base64_encode(random_bytes(32)) . "\n" . file_get_contents($keyfile));
$rotated = FieldCipher::fromKeyFile($keyfile);
$check('Rotation: after adding key k2 the active key is k2 and the old value still decrypts', $rotated->activeKeyId() === 'k2' && $rotated->decrypt($stored[42], 'reviews.comments:42') === $comments[42]);
$new = $rotated->encrypt($comments[42], 'reviews.comments:42');
$check('Rotation: re-encrypted value carries the new key id (' . FieldCipher::keyIdOf($new) . ')', FieldCipher::keyIdOf($new) === 'k2');
unlink($keyfile); unlink($otherKey);

$out();
$out($fails === 0 ? 'RESULT: all checks passed' : "RESULT: $fails check(s) FAILED");
exit($fails === 0 ? 0 : 1);
