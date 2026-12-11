<?php
/**
 * Gajraj Global Services — enquiry & job-application endpoint.
 * POST /api/enquiry.php  (multipart/form-data)  →  JSON
 *
 * - Server-side validation (never trusts the browser)
 * - Honeypot + time-trap spam protection, same-origin check
 * - Rate limiting per hashed IP (stored in the same database)
 * - PDO prepared statements only (MySQL in production)
 * - Tags every record with timestamp, source page and division
 * - Emails the right division inbox via mail(), and acknowledges the visitor
 * - Resumes are stored OUTSIDE the web root with random names, never executed
 *
 * Configuration lives in a file that is NOT committed (see server/config.example.php).
 * Lookup order: ../../gajraj-private/config.php (outside public_html), then ./config.php.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Referrer-Policy: same-origin');

// Fallbacks in case the mbstring extension is not enabled on the host.
if (!function_exists('mb_substr')) {
    function mb_substr(string $s, int $start, ?int $len = null): string {
        $chars = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return implode('', array_slice($chars, $start, $len));
    }
}
if (!function_exists('mb_strlen')) {
    function mb_strlen(string $s): int { return preg_match_all('/./us', $s); }
}

function respond(int $status, array $body): void {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(405, ['ok' => false, 'message' => 'Method not allowed.']);
}

$configPaths = [
    getenv('GAJRAJ_CONFIG') ?: '',
    dirname(__DIR__, 2) . '/gajraj-private/config.php',
    __DIR__ . '/config.php',
];
$config = null;
foreach ($configPaths as $p) {
    if ($p !== '' && is_file($p)) { $config = require $p; break; }
}
if (!is_array($config)) {
    respond(503, ['ok' => false, 'message' => 'The enquiry system is being set up.']);
}

/* ---------- Same-origin check ---------- */
$allowedHosts = $config['allowed_hosts'] ?? ['gajrajglobalservices.com', 'www.gajrajglobalservices.com'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
$originHost = $origin !== '' ? (parse_url($origin, PHP_URL_HOST) ?: '') : '';
if ($originHost === '' || !in_array(strtolower($originHost), $allowedHosts, true)) {
    respond(403, ['ok' => false, 'message' => 'Please submit the form from our website.']);
}

/* ---------- Allowed values (mirror of src/lib/forms.ts) ---------- */
const ENQUIRY_DIVISIONS = ['estate', 'bastion', 'solutions', 'enterprise', 'general'];
const CAREER_DIVISIONS = ['bastion', 'solutions', 'estate'];
const EXPERIENCE = ['Fresher', 'Less than 1 year', '1–3 years', '3–5 years', 'More than 5 years'];
const MAX_RESUME = 5 * 1024 * 1024;
// Company-home General Enquiry (27 Nov 2026). Always emailed to the group inbox unless config overrides notify.general.
const GENERAL_TOPICS = ['General', 'Estate', 'Bastion', 'Solutions', 'Enterprise', 'Careers', 'Partnership', 'Other'];
const PREFERRED_CONTACT = ['WhatsApp', 'Call', 'Email'];
const GENERAL_INBOX = 'gajrajglobalservices@gmail.com';

function field(string $k, int $max = 200): string {
    $v = $_POST[$k] ?? '';
    if (!is_string($v)) return '';
    $v = trim(preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v) ?? '');
    return mb_substr($v, 0, $max);
}
function oneLine(string $v): string { return trim(preg_replace('/[\r\n]+/', ' ', $v) ?? ''); }

$formType = field('form_type', 20);
$isApp = $formType === 'application';
$isGeneral = $formType === 'general';
if (!in_array($formType, ['enquiry', 'application', 'general'], true)) {
    respond(422, ['ok' => false, 'message' => 'Unknown form.']);
}

/* ---------- Spam: honeypot + time-trap ---------- */
if (field('website') !== '') {
    respond(200, ['ok' => true, 'ref' => 'GGS-' . strtoupper(bin2hex(random_bytes(3)))]); // silently drop
}
$ts = (int) field('ts', 12);
$age = time() - $ts;
if ($ts <= 0 || $age < (int) ($config['min_fill_seconds'] ?? 3) || $age > 6 * 3600) {
    respond(422, ['ok' => false, 'message' => 'Please reload the page and submit the form again.']);
}

/* ---------- Validation ---------- */
$errors = [];
$division = $isGeneral ? 'general' : field('division', 20);
if (!in_array($division, $isApp ? CAREER_DIVISIONS : ENQUIRY_DIVISIONS, true)) $errors['division'] = 'Please choose a division.';
$choice = oneLine(field($isApp ? 'role' : ($isGeneral ? 'topic' : 'requirement'), 120));
if ($isGeneral && !in_array($choice, GENERAL_TOPICS, true)) $errors['choice'] = 'Please choose what your enquiry is about.';
elseif ($choice === '') $errors['choice'] = $isApp ? 'Please choose the role you are applying for.' : 'Please choose what you need.';
$preferred = $isGeneral ? field('preferred_contact', 20) : '';
if ($isGeneral && !in_array($preferred, PREFERRED_CONTACT, true)) $errors['preferred_contact'] = 'Please choose how we should contact you.';
$name = oneLine(field('name', 80));
if (mb_strlen($name) < 2) $errors['name'] = 'Please enter your full name.';
$phone = preg_replace('/\D/', '', field('phone', 20)) ?? '';
if (strlen($phone) === 12 && str_starts_with($phone, '91')) $phone = substr($phone, 2);
if (strlen($phone) === 11 && str_starts_with($phone, '0')) $phone = substr($phone, 1);
if (!preg_match('/^[2-9]\d{9}$/', $phone)) $errors['phone'] = 'Please enter a 10-digit phone number.';
$email = oneLine(field('email', 120));
if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) $errors['email'] = 'Please check the email address.';
$city = oneLine(field('city', 80));
if (!$isGeneral && mb_strlen($city) < 2) $errors['city'] = 'Please enter your city or area.';
$company = oneLine(field('company', 120));
$message = field('message', 1500);
$experience = $isApp ? field('experience', 40) : '';
if ($isApp && !in_array($experience, EXPERIENCE, true)) $errors['experience'] = 'Please choose your experience.';
if ($isGeneral && $preferred === 'Email' && $email === '') $errors['email'] = 'Please add your email so we can reply by email.';
if (field('consent', 5) !== 'yes') $errors['consent'] = 'Please tick the consent box so we can contact you.';
$sourcePage = mb_substr(field('source_page', 200), 0, 200);
if ($sourcePage !== '' && !preg_match('#^/[A-Za-z0-9/_\-.]*$#', $sourcePage)) $sourcePage = '';
$utm = preg_replace('/[^A-Za-z0-9_\-.]/', '', field('utm', 60)) ?? '';

/* ---------- Resume (applications only) ---------- */
$resumeTmp = null; $resumeExt = null; $resumeOriginal = null;
if ($isApp && isset($_FILES['resume']) && is_array($_FILES['resume']) && ($_FILES['resume']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
    $f = $_FILES['resume'];
    if ($f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name'])) {
        $errors['resume'] = 'The file could not be uploaded. Please try again.';
    } elseif ($f['size'] > MAX_RESUME) {
        $errors['resume'] = 'The file is larger than 5 MB.';
    } else {
        $ext = strtolower(pathinfo((string) $f['name'], PATHINFO_EXTENSION));
        $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']) ?: '';
        $head = (string) file_get_contents($f['tmp_name'], false, null, 0, 8);
        $ok = ($ext === 'pdf' && $mime === 'application/pdf' && str_starts_with($head, '%PDF'))
            || ($ext === 'doc' && in_array($mime, ['application/msword', 'application/x-ole-storage', 'application/CDFV2', 'application/vnd.ms-office'], true) && str_starts_with($head, "\xD0\xCF\x11\xE0"))
            || ($ext === 'docx' && in_array($mime, ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/zip', 'application/octet-stream'], true) && str_starts_with($head, "PK\x03\x04"));
        if (!$ok) $errors['resume'] = 'Please upload a PDF, DOC or DOCX file.';
        else { $resumeTmp = $f['tmp_name']; $resumeExt = $ext; $resumeOriginal = oneLine(basename((string) $f['name'])); }
    }
}

if ($errors) respond(422, ['ok' => false, 'errors' => $errors]);

/* ---------- Database ---------- */
try {
    $db = $config['db'];
    $pdo = new PDO($db['dsn'], $db['user'] ?? null, $db['password'] ?? null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
} catch (Throwable $e) {
    error_log('[gajraj-enquiry] DB connect failed: ' . $e->getMessage());
    respond(503, ['ok' => false, 'message' => 'We could not save your details just now.']);
}

/* ---------- Rate limit (per hashed IP) ---------- */
$ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
$ipHash = hash_hmac('sha256', $ip, (string) ($config['ip_salt'] ?? 'change-me'));
$limits = $config['rate_limit'] ?? ['per_10_min' => 5, 'per_day' => 20];
$now = new DateTimeImmutable('now', new DateTimeZone('Asia/Kolkata'));
$count = function (string $since) use ($pdo, $ipHash): int {
    $st = $pdo->prepare('SELECT COUNT(*) FROM submissions WHERE ip_hash = ? AND created_at >= ?');
    $st->execute([$ipHash, $since]);
    return (int) $st->fetchColumn();
};
if ($count($now->modify('-10 minutes')->format('Y-m-d H:i:s')) >= (int) $limits['per_10_min']
    || $count($now->modify('-1 day')->format('Y-m-d H:i:s')) >= (int) $limits['per_day']) {
    respond(429, ['ok' => false, 'message' => 'Too many submissions from your connection. Please call us instead.']);
}

/* ---------- Store resume outside the web root ---------- */
$resumePath = null;
if ($resumeTmp !== null) {
    $dir = rtrim((string) ($config['upload_dir'] ?? (dirname(__DIR__, 2) . '/gajraj-uploads')), '/');
    if (!is_dir($dir) && !mkdir($dir, 0750, true)) {
        respond(503, ['ok' => false, 'message' => 'We could not save your resume just now.']);
    }
    // If the folder is ever inside the web root, make sure nothing in it can be served or executed.
    if (!is_file($dir . '/.htaccess')) {
        @file_put_contents($dir . '/.htaccess', "Require all denied\nOptions -ExecCGI -Indexes\nphp_flag engine off\n");
    }
    $resumePath = $now->format('Y/m/') . bin2hex(random_bytes(16)) . '.' . $resumeExt;
    if (!is_dir($dir . '/' . $now->format('Y/m')) && !mkdir($dir . '/' . $now->format('Y/m'), 0750, true)) {
        respond(503, ['ok' => false, 'message' => 'We could not save your resume just now.']);
    }
    if (!move_uploaded_file($resumeTmp, $dir . '/' . $resumePath)) {
        respond(503, ['ok' => false, 'message' => 'We could not save your resume just now.']);
    }
    @chmod($dir . '/' . $resumePath, 0640);
}

/* ---------- Insert ---------- */
$ref = 'GGS-' . $now->format('ymd') . '-' . strtoupper(bin2hex(random_bytes(3)));
try {
    $st = $pdo->prepare('INSERT INTO submissions
        (ref, created_at, form_type, division, requirement, role, name, phone, email, company, city, message,
         experience, resume_path, resume_original_name, source_page, utm_source, ip_hash, user_agent, consent_at, status, preferred_contact)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
    $st->execute([
        $ref, $now->format('Y-m-d H:i:s'), $formType, $division,
        $isApp ? null : $choice, $isApp ? $choice : null,
        $name, $phone, $email !== '' ? $email : null, $company !== '' ? $company : null, $city,
        $message !== '' ? $message : null, $isApp ? $experience : null,
        $resumePath, $resumeOriginal, $sourcePage !== '' ? $sourcePage : null, $utm !== '' ? $utm : null,
        $ipHash, mb_substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255), $now->format('Y-m-d H:i:s'), 'new',
        $preferred !== '' ? $preferred : null,
    ]);
} catch (Throwable $e) {
    error_log('[gajraj-enquiry] insert failed: ' . $e->getMessage());
    respond(503, ['ok' => false, 'message' => 'We could not save your details just now.']);
}

/* ---------- Notify the division, acknowledge the visitor ---------- */
$divisionNames = [
    'estate' => 'Gajraj Estate', 'bastion' => 'Gajraj Bastion', 'solutions' => 'Gajraj Solutions',
    'enterprise' => 'Gajraj Enterprise', 'general' => 'Gajraj Global Services',
];
$divName = $divisionNames[$division] ?? 'Gajraj Global Services';
$notify = $config['notify'] ?? [];
$to = $isGeneral ? ($notify['general'] ?? GENERAL_INBOX) : ($isApp ? ($notify['careers_' . $division] ?? $notify['careers'] ?? $notify[$division] ?? $notify['default'] ?? '') : ($notify[$division] ?? $notify['default'] ?? ''));
$from = (string) ($config['mail_from'] ?? '');
$clean = fn(string $v): string => str_replace(["\r", "\n"], ' ', $v);

if ($to !== '' && $from !== '' && function_exists('mail')) {
    $subject = ($isApp ? 'New job application' : ($isGeneral ? "New general enquiry ($choice)" : 'New enquiry')) . " — $divName — $ref";
    $lines = [
        "Reference: $ref",
        'Received: ' . $now->format('d M Y, h:i A') . ' IST',
        "Form: $formType",
        "Division: $divName",
        ($isApp ? 'Role: ' : ($isGeneral ? 'Enquiry about: ' : 'Requirement: ')) . $choice,
        "Name: $name",
        "Phone: $phone",
        'Email: ' . ($email ?: '—'),
        'Organisation: ' . ($company ?: '—'),
        'City/area: ' . ($city ?: '—'),
    ];
    if ($isGeneral) $lines[] = "Preferred contact: $preferred";
    if ($isApp) { $lines[] = "Experience: $experience"; $lines[] = 'Resume: ' . ($resumePath ? "stored as $resumePath" : 'not attached'); }
    $lines[] = 'Source page: ' . ($sourcePage ?: '—');
    $lines[] = '';
    $lines[] = 'Message:';
    $lines[] = $message ?: '—';
    $headers = [
        'From: ' . $clean($from),
        'Content-Type: text/plain; charset=UTF-8',
        'X-Mailer: gajraj-enquiry',
    ];
    if ($email !== '') $headers[] = 'Reply-To: ' . $clean($email);
    if (!@mail($clean($to), '=?UTF-8?B?' . base64_encode($subject) . '?=', implode("\n", $lines), implode("\r\n", $headers))) {
        error_log("[gajraj-enquiry] notify mail failed for $ref");
    }
    if ($email !== '' && !empty($config['send_acknowledgement'])) {
        $ack = "Dear $name,\n\nThank you for contacting $divName. We have received your " . ($isApp ? 'application' : 'enquiry') . " (reference $ref) and our team will call you" . ($isApp ? ' if your profile matches an opening. Registering your profile does not guarantee employment.' : ', usually within one working day.') . "\n\nGajraj Global Services Pvt. Ltd.\nServing Humanity. Building Legacy.\n";
        @mail($clean($email), '=?UTF-8?B?' . base64_encode("We received your " . ($isApp ? 'application' : 'enquiry') . " — $ref") . '?=', $ack, implode("\r\n", ['From: ' . $clean($from), 'Content-Type: text/plain; charset=UTF-8']));
    }
}

respond(200, ['ok' => true, 'ref' => $ref]);
