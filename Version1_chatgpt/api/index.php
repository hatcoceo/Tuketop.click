<?php
declare(strict_types=1);
require __DIR__.'/config.php';
ini_set('session.use_strict_mode','1');
$secure=(!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS']!=='off');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>$secure,'httponly'=>true,'samesite'=>'Lax']);
session_start();
$action=$_GET['action']??''; $b=body();
try {
 if($action==='register' || $action==='login') {
   $u=trim((string)($b['username']??'')); $p=(string)($b['password']??'');
   if(!preg_match('/^[a-zA-Z0-9_]{3,24}$/',$u) || strlen($p)<8 || strlen($p)>200) json_out(['ok'=>false,'error'=>'Tên đăng nhập 3–24 ký tự (chữ, số, _) và mật khẩu từ 8 ký tự.'],422);
   if($action==='register') {
     $hash=password_hash($p,PASSWORD_DEFAULT);
     try {$q=db()->prepare('INSERT INTO users(username,password_hash,created_at) VALUES(?,?,NOW())');$q->execute([$u,$hash]);$id=(int)db()->lastInsertId();}
     catch(PDOException $e){if($e->getCode()==='23000') json_out(['ok'=>false,'error'=>'Tên đăng nhập đã được sử dụng.'],409);throw $e;}
   } else { $q=db()->prepare('SELECT id,username,password_hash,is_owner FROM users WHERE username=?');$q->execute([$u]);$row=$q->fetch();if(!$row||!password_verify($p,$row['password_hash']))json_out(['ok'=>false,'error'=>'Tên đăng nhập hoặc mật khẩu không đúng.'],401);$id=(int)$row['id']; }
   session_regenerate_id(true);$q=db()->prepare('SELECT id,username,is_owner FROM users WHERE id=?');$q->execute([$id]);$row=$q->fetch();$_SESSION['user']=['id'=>(int)$row['id'],'username'=>$row['username'],'is_owner'=>(bool)$row['is_owner']];json_out(['ok'=>true]);
 }
 if($action==='me'){ if(!isset($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(32)); json_out(['ok'=>true,'user'=>$_SESSION['user']??null,'csrf'=>$_SESSION['csrf']]); }
 if($action==='logout'){$_SESSION=[];if(ini_get('session.use_cookies')){$p=session_get_cookie_params();setcookie(session_name(),'',time()-42000,$p['path'],$p['domain'],$p['secure'],$p['httponly']);}session_destroy();json_out(['ok'=>true]);}
 $user=require_user(); $uid=(string)$user['id'];
 if($_SERVER['REQUEST_METHOD']==='POST') {
   if(!hash_equals($_SESSION['csrf']??'',(string)($b['csrf']??''))) json_out(['ok'=>false,'error'=>'Yêu cầu không hợp lệ'],403);
   $c=(string)($b['collection']??'');$allowed=['profiles','posts','comments','likes','chat'];if(!in_array($c,$allowed,true))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
   $d=$b['data']??[];if(!is_array($d))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
   if($action==='add'){
     $text=(string)($d['text']??'');$max=$c==='posts'?200:100;if(!valid_text($text,$max))json_out(['ok'=>false,'error'=>'Nội dung không hợp lệ'],422);
     if($c==='comments' && empty($d['post']))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);
     if($c==='comments'){$q=db()->prepare('INSERT INTO comments(uid,post_id,content,created_at) VALUES(?,?,?,NOW())');$q->execute([$uid,(int)$d['post'],$text]);}elseif($c==='posts'){$q=db()->prepare('INSERT INTO posts(uid,content,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$text]);}elseif($c==='chat'){$q=db()->prepare('INSERT INTO chat(uid,content,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$text]);}else{json_out(['ok'=>false,'error'=>'Không thể thêm mục này'],422);} json_out(['ok'=>true,'id'=>(string)db()->lastInsertId()]);
   }
   if($action==='put'){
     $id=(string)($b['id']??'');
     if($c==='profiles'){$h=(string)($d['handle']??'');$a=(string)($d['avatar']??'❔');if(!valid_text($h,10)||mb_strlen($h)<2)json_out(['ok'=>false,'error'=>'Tên hiển thị không hợp lệ'],422);$q=db()->prepare('SELECT id FROM profiles WHERE handle=? AND uid<>?');$q->execute([$h,$uid]);if($q->fetch())json_out(['ok'=>false,'error'=>'Tên hiển thị đã được sử dụng'],409);$q=db()->prepare('INSERT INTO profiles(uid,handle,avatar,created_at) VALUES(?,?,?,NOW()) ON DUPLICATE KEY UPDATE handle=VALUES(handle),avatar=VALUES(avatar)');$q->execute([$uid,$h,$a]);json_out(['ok'=>true]);}
     if($c==='likes'){$post=(string)($d['post']??'');$q=db()->prepare('INSERT IGNORE INTO likes(id,post_id,uid,created_at) VALUES(?,?,?,NOW())');$q->execute([$id,$post,$uid]);json_out(['ok'=>true]);}
     json_out(['ok'=>false,'error'=>'Không được phép cập nhật mục này'],403);
   }
   if($action==='delete'){
     $id=(string)($b['id']??'');
     if($c==='likes'){$q=db()->prepare('DELETE FROM likes WHERE id=? AND uid=?');$q->execute([$id,$uid]);json_out(['ok'=>true]);}
     if($c==='posts'){$q=db()->prepare('DELETE FROM posts WHERE id=? AND (uid=? OR ?)');$q->execute([$id,$uid,(int)$user['is_owner']]);json_out(['ok'=>true]);}
     json_out(['ok'=>false,'error'=>'Không được phép xóa mục này'],403);
   }
 }
 if($action==='snapshot'){
   $data=[];
   $queries=['profiles'=>'SELECT uid AS id,uid,handle,avatar,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM profiles ORDER BY created_at DESC LIMIT 500','posts'=>'SELECT id,uid,content AS text,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM posts ORDER BY created_at DESC LIMIT 100','comments'=>'SELECT id,post_id AS post,uid,content AS text,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM comments ORDER BY created_at ASC LIMIT 500','likes'=>'SELECT id,post_id AS post,uid,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM likes LIMIT 1000','chat'=>'SELECT id,uid,content AS text,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM chat ORDER BY created_at DESC LIMIT 80'];
   foreach($queries as $k=>$sql){$data[$k]=db()->query($sql)->fetchAll();foreach($data[$k] as &$r){$r['id']=(string)$r['id'];$r['uid']=(string)$r['uid'];}unset($r);}
   json_out(['ok'=>true,'data'=>$data]);
 }
 json_out(['ok'=>false,'error'=>'Không tìm thấy yêu cầu'],404);
} catch(Throwable $e){error_log((string)$e);json_out(['ok'=>false,'error'=>'Lỗi máy chủ. Kiểm tra cấu hình và nhật ký PHP.'],500);}
