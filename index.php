<?php
declare(strict_types=1);

function security_headers(): void {
    $isHttps = str_starts_with($GLOBALS['config']['origin'] ?? 'https://', 'https://')
        || (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('X-XSS-Protection: 1; mode=block');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    if ($isHttps) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; media-src 'self' https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'");
}

security_headers();

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$configPath = is_file(dirname(__DIR__) . '/config.php')
    ? dirname(__DIR__) . '/config.php'
    : __DIR__ . '/private/config.php';

function result(array $value, int $status = 200): never {
    security_headers();
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function fail(string $message, int $status = 400): never {
    result(['error' => $message], $status);
}

function page(string $file, array $meta = [], bool $public = false): never {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header($public ? 'Cache-Control: public, max-age=300' : 'Cache-Control: private, no-store');
    $origin = rtrim($GLOBALS['config']['origin'] ?? '', '/');
    $defaults = [
        'OG_TITLE' => 'Diário da Amazônia',
        'OG_DESCRIPTION' => 'A Amazônia contada todos os dias.',
        'OG_SITE_NAME' => 'Diário da Amazônia',
        'OG_TYPE' => 'website',
        'OG_URL' => $origin . '/',
        'OG_IMAGE' => $origin . '/assets/capa-aerea.jpg',
        'OG_IMAGE_ALT' => 'Diário da Amazônia',
    ];
    $replace = [];
    foreach (array_merge($defaults, $meta) as $key => $value) {
        $replace['{{' . $key . '}}'] = htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
    }
    $html = file_get_contents(__DIR__ . '/private/' . $file);
    echo str_replace(array_keys($replace), array_values($replace), $html);
    exit;
}

function share_meta(string $path): array {
    $origin = rtrim($GLOBALS['config']['origin'], '/');
    $row = query('SELECT content FROM documents WHERE id=?', ['portal'])->fetch();
    $data = $row
        ? json_decode($row['content'], true)
        : json_decode(file_get_contents(__DIR__ . '/private/default.json'), true);
    $settings = $data['settings'];
    $meta = [
        'OG_TITLE' => $settings['title'],
        'OG_DESCRIPTION' => $settings['tagline'],
        'OG_SITE_NAME' => $settings['title'],
        'OG_TYPE' => 'website',
        'OG_URL' => $origin . $path,
        'OG_IMAGE' => $settings['hero'],
        'OG_IMAGE_ALT' => $settings['title'],
    ];
    if (preg_match('#^/noticia/([a-zA-Z0-9-]+)$#', $path, $matches)) {
        foreach ($data['articles'] as $article) {
            if ($article['id'] === $matches[1]
                && $article['published']
                && strtotime($article['publishedAt']) <= time()) {
                $meta['OG_TITLE'] = $article['title'];
                $meta['OG_DESCRIPTION'] = $article['summary'] !== ''
                    ? $article['summary']
                    : $settings['tagline'];
                $meta['OG_TYPE'] = 'article';
                $meta['OG_URL'] = $origin . '/noticia/' . $article['id'];
                $meta['OG_IMAGE'] = $article['image'];
                $meta['OG_IMAGE_ALT'] = $article['title'];
                break;
            }
        }
    }
    $image = $meta['OG_IMAGE'];
    if (!url_ok($image, true)) $image = '/assets/capa-aerea.jpg';
    $meta['OG_IMAGE'] = str_starts_with($image, '/') ? $origin . $image : $image;
    return $meta;
}

function start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    $secure = str_starts_with($GLOBALS['config']['origin'] ?? '', 'https://');
    session_name('diario_session');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    ini_set('session.use_strict_mode', '1');
    session_start();
}

function user(): ?string {
    start_session();
    if (empty($_SESSION['email']) || ($_SESSION['expires'] ?? 0) < time()) return null;
    $q = $GLOBALS['db']->prepare('SELECT password FROM users WHERE email=?');
    $q->execute([$_SESSION['email']]);
    $hash = $q->fetchColumn();
    if (!$hash || !hash_equals(hash('sha256', $hash), (string)($_SESSION['version'] ?? ''))) return null;
    return $_SESSION['email'];
}

function require_user(): string {
    $email = user();
    if (!$email) fail('Entre com a conta autorizada da redação.', 403);
    return $email;
}

function origin_ok(): void {
    if (($_SERVER['HTTP_ORIGIN'] ?? '') !== rtrim($GLOBALS['config']['origin'], '/')) {
        fail('Origem da solicitação inválida.', 403);
    }
}

function rate_limit(string $action, int $maxAttempts = 5, int $windowSeconds = 900): void {
    $id = hash('sha256', $action . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    $attempt = query('SELECT count,expires FROM attempts WHERE id=?', [$id])->fetch();
    if ($attempt && $attempt['expires'] > time() && (int)$attempt['count'] >= $maxAttempts) {
        fail('Muitas tentativas. Aguarde ' . intdiv($windowSeconds, 60) . ' minutos.', 429);
    }
}

function record_attempt(string $action): void {
    $id = hash('sha256', $action . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    $attempt = query('SELECT count,expires FROM attempts WHERE id=?', [$id])->fetch();
    $count = $attempt && $attempt['expires'] > time() ? (int)$attempt['count'] + 1 : 1;
    if ($attempt) {
        query('UPDATE attempts SET count=?,expires=? WHERE id=?', [$count, time() + 900, $id]);
    } else {
        query('INSERT INTO attempts VALUES(?,?,?)', [$id, $count, time() + 900]);
    }
}

function clear_attempts(string $action): void {
    $id = hash('sha256', $action . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    query('DELETE FROM attempts WHERE id=?', [$id]);
}

function input(int $limit = 2000000): array {
    if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > $limit) fail('Conteúdo acima do limite.', 413);
    $raw = file_get_contents('php://input');
    if (strlen($raw) > $limit) fail('Conteúdo acima do limite.', 413);
    $body = json_decode($raw, true);
    if (!is_array($body)) fail('Dados inválidos.');
    return $body;
}

function url_ok($v, bool $required = false, bool $local = true): bool {
    if (!is_string($v) || strlen($v) > 2000) return false;
    if ($v === '') return !$required;
    if ($local && preg_match('#^/(assets|media)/[a-zA-Z0-9_./%\-]+$#', $v) && !str_contains($v, '..')) return true;
    $u = parse_url($v);
    return filter_var($v, FILTER_VALIDATE_URL) !== false
        && ($u['scheme'] ?? '') === 'https'
        && !isset($u['user']) && !isset($u['pass']);
}

function text_ok($v, int $limit, bool $required = false): bool {
    return is_string($v) && strlen($v) <= $limit && (!$required || trim($v) !== '');
}

function validate(array $d): array {
    if (!isset($d['settings'], $d['articles'], $d['sponsors'], $d['videos'])
        || !is_array($d['settings']) || !is_array($d['articles'])
        || !is_array($d['sponsors']) || !is_array($d['videos'])) {
        fail('Estrutura de conteúdo inválida.');
    }
    if (count($d['articles']) > 500 || count($d['sponsors']) > 50 || count($d['videos']) > 50) {
        fail('Limite de itens excedido.');
    }
    $s = $d['settings'];
    if (!text_ok($s['title'] ?? null, 240, true)
        || !text_ok($s['tagline'] ?? null, 450, true)
        || !text_ok($s['about'] ?? null, 6000)
        || !text_ok($s['streamName'] ?? null, 240)
        || !is_string($s['whatsapp'] ?? null)
        || !preg_match('/^\d{0,15}$/', $s['whatsapp'])) {
        fail('Configurações inválidas.');
    }
    foreach (['logo', 'hero', 'video', 'instagram', 'stream'] as $k) {
        if (!url_ok($s[$k] ?? null, in_array($k, ['logo', 'hero']))) {
            fail('Endereço inválido: ' . $k);
        }
    }
    $ids = [];
    foreach ($d['articles'] as $a) {
        if (!is_array($a)
            || !text_ok($a['id'] ?? null, 100, true)
            || !preg_match('/^[a-zA-Z0-9-]+$/', $a['id'])
            || isset($ids[$a['id']])) {
            fail('Identificador de notícia inválido.');
        }
        $ids[$a['id']] = true;
        if (!text_ok($a['title'] ?? null, 540, true)
            || !text_ok($a['summary'] ?? null, 1500)
            || !text_ok($a['body'] ?? null, 180000, true)
            || !text_ok($a['author'] ?? null, 360, true)
            || !in_array($a['category'] ?? null, ['Amazônia', 'Cidades', 'Cultura', 'Meio ambiente', 'Economia'], true)
            || !url_ok($a['image'] ?? null, true)
            || !text_ok($a['publishedAt'] ?? null, 40, true)
            || strtotime($a['publishedAt']) === false) {
            fail('Revise os campos da notícia.');
        }
        foreach (['published', 'featured', 'illustrative'] as $k) {
            if (!is_bool($a[$k] ?? null)) fail('Opção inválida.');
        }
    }
    foreach ($d['sponsors'] as $p) {
        if (!text_ok($p['id'] ?? null, 100, true)
            || !text_ok($p['name'] ?? null, 300, true)
            || !url_ok($p['image'] ?? null)
            || !url_ok($p['url'] ?? null, false, false)) {
            fail('Patrocinador inválido.');
        }
    }
    foreach ($d['videos'] as $v) {
        if (!text_ok($v['id'] ?? null, 100, true)
            || !text_ok($v['title'] ?? null, 540, true)
            || !url_ok($v['url'] ?? null, true)
            || !url_ok($v['poster'] ?? null, true)) {
            fail('Vídeo inválido.');
        }
    }
    return $d;
}

function schema(PDO $db): void {
    $sqlite = $db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
    $db->exec($sqlite
        ? 'CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY,password TEXT NOT NULL)'
        : 'CREATE TABLE IF NOT EXISTS users(email VARCHAR(190) PRIMARY KEY,password VARCHAR(255) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
    $db->exec($sqlite
        ? 'CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY,content TEXT NOT NULL,revision INTEGER NOT NULL,updated_at TEXT NOT NULL)'
        : 'CREATE TABLE IF NOT EXISTS documents(id VARCHAR(30) PRIMARY KEY,content MEDIUMTEXT NOT NULL,revision INT NOT NULL,updated_at VARCHAR(40) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
    $db->exec($sqlite
        ? 'CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY,count INTEGER NOT NULL,expires INTEGER NOT NULL)'
        : 'CREATE TABLE IF NOT EXISTS attempts(id VARCHAR(64) PRIMARY KEY,count INT NOT NULL,expires BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
    $db->exec($sqlite
        ? 'CREATE TABLE IF NOT EXISTS audit_events(id TEXT PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,created_at TEXT NOT NULL)'
        : 'CREATE TABLE IF NOT EXISTS audit_events(id VARCHAR(64) PRIMARY KEY,actor VARCHAR(190) NOT NULL,action VARCHAR(50) NOT NULL,created_at VARCHAR(40) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
}

function query(string $sql, array $params = []): PDOStatement {
    $q = $GLOBALS['db']->prepare($sql);
    $q->execute($params);
    return $q;
}

function audit(string $email, string $action): void {
    query('INSERT INTO audit_events VALUES(?,?,?,?)', [bin2hex(random_bytes(16)), $email, $action, gmdate('c')]);
}

function ready(): bool {
    try {
        return (int)query('SELECT COUNT(*) FROM users')->fetchColumn() > 0;
    } catch (Throwable $e) {
        return false;
    }
}

if (!is_file($configPath)) {
    if (str_starts_with($path, '/api/')) fail('A instalação ainda não foi configurada.', 503);
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    http_response_code(503);
    echo '<h1>Instalação do Diário da Amazônia</h1><p>Copie private/config.example.php para private/config.php, preencha os dados da hospedagem e abra /instalar.</p>';
    exit;
}

$config = require $configPath;

try {
    if (!is_array($config) || empty($config['origin'])) throw new RuntimeException('Configuração inválida.');

    $db = new PDO(
        'mysql:host=' . $config['db_host'] . ';dbname=' . $config['db_name'] . ';charset=utf8mb4',
        $config['db_user'],
        $config['db_password']
    );
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

    if ($path === '/instalar') {
        start_session();
        if (ready()) fail('O portal já foi instalado. Entre no painel.', 403);
        if ($method === 'POST') {
            $key = (string)($_POST['key'] ?? '');
            $expected = (string)($config['install_key'] ?? '');
            if (strlen($expected) < 32 || str_starts_with($expected, 'CRIE_') || !hash_equals($expected, $key)) {
                fail('Chave de instalação inválida.', 403);
            }
            if (!hash_equals($_SESSION['install_csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) {
                fail('Sessão de instalação inválida.', 403);
            }
            $email = strtolower(trim((string)($_POST['email'] ?? '')));
            $pass = (string)($_POST['password'] ?? '');
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190 || strlen($pass) < 12 || strlen($pass) > 200) {
                fail('Informe e-mail válido e senha de 12 a 200 caracteres.');
            }
            schema($db);
            $db->beginTransaction();
            $q = query('SELECT COUNT(*) FROM users');
            if ((int)$q->fetchColumn() > 0) {
                $db->rollBack();
                fail('O portal já foi instalado.', 403);
            }
            query('INSERT INTO users VALUES(?,?)', [$email, password_hash($pass, PASSWORD_DEFAULT)]);
            $db->commit();
            unset($_SESSION['install_csrf']);
            header('Location: /entrar');
            exit;
        }
        $_SESSION['install_csrf'] = bin2hex(random_bytes(24));
        $csrf = htmlspecialchars($_SESSION['install_csrf'], ENT_QUOTES, 'UTF-8');
        security_headers();
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        echo '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Instalar Diário da Amazônia</title><body style="font:16px Arial;background:#edf1df;color:#174531;padding:35px;max-width:600px;margin:auto"><h1>Instalar Diário da Amazônia</h1><p>Crie o acesso da redação. A instalação é realizada uma única vez.</p><form method="post"><input type="hidden" name="csrf" value="' . $csrf . '"><p><label>Chave de instalação<br><input type="password" name="key" required style="padding:10px;width:100%"></label></p><p><label>E-mail da redação<br><input type="email" name="email" required style="padding:10px;width:100%"></label></p><p><label>Senha (mínimo 12 caracteres)<br><input type="password" name="password" minlength="12" required style="padding:10px;width:100%"></label></p><button style="padding:12px;background:#07513b;color:white;border:0">Instalar portal</button></form></body></html>';
        exit;
    }

    if (!ready()) {
        if (str_starts_with($path, '/api/')) fail('Conclua a instalação em /instalar.', 503);
        header('Location: /instalar');
        exit;
    }

    if ($path === '/entrar') {
        page('login.html');
    }

    if ($path === '/painel' || $path === '/conta') {
        if (!user()) {
            header('Location: /entrar');
            exit;
        }
        page($path === '/conta' ? 'account.html' : 'app.html');
    }

    if ($path === '/api/login' && $method === 'POST') {
        origin_ok();
        start_session();
        $b = input(10000);
        $email = strtolower(trim((string)($b['email'] ?? '')));
        $pass = (string)($b['password'] ?? '');
        $action = 'login:' . $email;
        rate_limit($action, 5, 900);
        $row = query('SELECT password FROM users WHERE email=?', [$email])->fetch();
        if (!$row || !password_verify($pass, $row['password'])) {
            record_attempt($action);
            fail('E-mail ou senha inválidos.', 401);
        }
        clear_attempts($action);
        session_regenerate_id(true);
        $_SESSION['email'] = $email;
        $_SESSION['version'] = hash('sha256', $row['password']);
        $_SESSION['expires'] = time() + 28800;
        audit($email, 'login');
        result(['ok' => true]);
    }

    if ($path === '/api/logout' && $method === 'POST') {
        origin_ok();
        start_session();
        $_SESSION = [];
        session_destroy();
        setcookie('diario_session', '', [
            'expires' => time() - 3600,
            'path' => '/',
            'secure' => str_starts_with($config['origin'], 'https://'),
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        result(['ok' => true]);
    }

    if ($path === '/api/password' && $method === 'POST') {
        $email = require_user();
        origin_ok();
        $b = input(10000);
        $pass = (string)($b['password'] ?? '');
        $row = query('SELECT password FROM users WHERE email=?', [$email])->fetch();
        if (!$row || !password_verify((string)($b['current'] ?? ''), $row['password'])) {
            fail('Senha atual inválida.', 403);
        }
        if (strlen($pass) < 12 || strlen($pass) > 200) fail('Use uma senha de 12 a 200 caracteres.');
        $newHash = password_hash($pass, PASSWORD_DEFAULT);
        query('UPDATE users SET password=? WHERE email=?', [$newHash, $email]);
        $_SESSION['version'] = hash('sha256', $newHash);
        session_regenerate_id(true);
        audit($email, 'password.change');
        result(['ok' => true]);
    }

    if ($path === '/api/content' && $method === 'GET') {
        if (($_GET['admin'] ?? '') === '1') require_user();
        $row = query('SELECT content,revision FROM documents WHERE id=?', ['portal'])->fetch();
        $data = $row
            ? json_decode($row['content'], true)
            : json_decode(file_get_contents(__DIR__ . '/private/default.json'), true);
        if (($_GET['admin'] ?? '') !== '1') {
            $data['articles'] = array_values(array_filter(
                $data['articles'],
                fn($a) => $a['published'] && strtotime($a['publishedAt']) <= time()
            ));
        }
        result([
            'content' => $data,
            'revision' => $row ? (int)$row['revision'] : 0,
            'canEdit' => user() !== null,
        ]);
    }

    if ($path === '/api/content' && in_array($method, ['PUT', 'POST'], true)) {
        $email = require_user();
        origin_ok();
        rate_limit('content:' . $email, 30, 60);
        $b = input();
        if (!is_int($b['revision'] ?? null) || $b['revision'] < 0) fail('Revisão inválida.');
        $data = validate($b['content'] ?? []);
        $db->beginTransaction();
        try {
            if ($b['revision'] === 0) {
                if (query('SELECT id FROM documents WHERE id=?', ['portal'])->fetch()) {
                    $db->rollBack();
                    fail('Outra sessão alterou o portal. Recarregue antes de salvar.', 409);
                }
                query('INSERT INTO documents VALUES(?,?,?,?)', [
                    'portal',
                    json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                    1,
                    gmdate('c'),
                ]);
            } else {
                $q = query(
                    'UPDATE documents SET content=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?',
                    [json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), gmdate('c'), 'portal', $b['revision']]
                );
                if ($q->rowCount() === 0) {
                    $db->rollBack();
                    fail('Outra sessão alterou o portal. Recarregue antes de salvar.', 409);
                }
            }
            $db->commit();
        } catch (PDOException $e) {
            if ($db->inTransaction()) $db->rollBack();
            if ((string)$e->getCode() === '23000') fail('Conflito de edição. Recarregue antes de salvar.', 409);
            throw $e;
        }
        audit($email, 'content.save');
        result(['revision' => $b['revision'] + 1, 'savedAt' => gmdate('c')]);
    }

    if ($path === '/api/upload' && $method === 'POST') {
        $email = require_user();
        origin_ok();
        rate_limit('upload:' . $email, 20, 60);
        $f = $_FILES['file'] ?? null;
        if (!$f || $f['error'] !== UPLOAD_ERR_OK || $f['size'] <= 0 || $f['size'] > 10 * 1024 * 1024) {
            fail('Envie arquivo de até 10 MB.');
        }
        $head = file_get_contents($f['tmp_name'], false, null, 0, 32);
        $kind = null;
        if (str_starts_with($head, "\x89PNG\r\n\x1a\n")) {
            $kind = ['png', 'image/png'];
        } elseif (str_starts_with($head, "\xff\xd8\xff")) {
            $kind = ['jpg', 'image/jpeg'];
        } elseif (substr($head, 0, 4) === 'RIFF' && substr($head, 8, 4) === 'WEBP') {
            $kind = ['webp', 'image/webp'];
        } elseif (substr($head, 4, 4) === 'ftyp' && preg_match('/^(isom|mp4|avc|M4V)/', substr($head, 8, 4))) {
            $kind = ['mp4', 'video/mp4'];
        }
        if (!$kind) fail('Use JPG, PNG, WebP ou MP4.');
        $key = bin2hex(random_bytes(16)) . '.' . $kind[0];
        if (!move_uploaded_file($f['tmp_name'], __DIR__ . '/media/' . $key)) {
            fail('Não foi possível guardar o arquivo.', 503);
        }
        audit($email, 'upload');
        result(['url' => '/media/' . $key, 'type' => $kind[1]]);
    }

    if (str_starts_with($path, '/api/')) fail('Rota não encontrada.', 404);

    if ($path === '/' || preg_match('#^/noticia/[a-zA-Z0-9-]+$#', $path)) {
        page('app.html', share_meta($path), true);
    }

    fail('Página não encontrada.', 404);
} catch (Throwable $e) {
    if (isset($db) && $db->inTransaction()) $db->rollBack();
    error_log('Diário da Amazônia: ' . get_class($e) . ' - ' . $e->getMessage() . ' em ' . $e->getFile() . ':' . $e->getLine());
    fail('Não foi possível concluir. Verifique a configuração do banco e tente novamente.', 503);
}
