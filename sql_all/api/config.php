<?php
declare(strict_types=1);
// Nhập thông tin MySQL trong cPanel tại đây. Không đưa file này lên Git công khai.
const DB_HOST = 'localhost';
const DB_NAME = 'CPANEL_DATABASE_NAME';
const DB_USER = 'CPANEL_DATABASE_USER';
const DB_PASS = 'CHANGE_THIS_DATABASE_PASSWORD';
const APP_TIMEZONE = 'Asia/Ho_Chi_Minh';
date_default_timezone_set(APP_TIMEZONE);
function db(): PDO {
  static $pdo=null; if($pdo) return $pdo;
  $dsn='mysql:host='.DB_HOST.';dbname='.DB_NAME.';charset=utf8mb4';
  $pdo=new PDO($dsn,DB_USER,DB_PASS,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
  return $pdo;
}
function json_out(array $data,int $status=200): never { http_response_code($status); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); echo json_encode($data,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES); exit; }
function body(): array { $x=json_decode(file_get_contents('php://input'),true); return is_array($x)?$x:[]; }
function require_user(): array { if(empty($_SESSION['user'])) json_out(['ok'=>false,'error'=>'Vui lòng đăng nhập','code'=>'auth'],401); return $_SESSION['user']; }
function valid_text(string $s,int $max): bool { return mb_strlen($s,'UTF-8')<=$max && preg_match('/[0-9\x{1F000}-\x{1FAFF}\x{2600}-\x{27BF}]/u',$s)===1; }
