<?php
declare(strict_types=1);
require __DIR__.'/config.php';
ini_set('session.use_strict_mode','1');
$secure=(!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS']!=='off');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>$secure,'httponly'=>true,'samesite'=>'Lax']);
session_start();
$action=$_GET['action']??''; $b=body();

// ===== Ghi nhớ đăng nhập (remember me) =====
// Cookie "remember_me" = selector:validator. DB chỉ lưu SHA-256 của validator nên lộ DB cũng không dùng được cookie.
const REMEMBER_COOKIE='remember_me';
const REMEMBER_DAYS=90;
function remember_set_cookie(string $value,int $expires): void {
  global $secure;
  setcookie(REMEMBER_COOKIE,$value,['expires'=>$expires,'path'=>'/','secure'=>$secure,'httponly'=>true,'samesite'=>'Lax']);
}
function remember_issue(int $uid): void {
  $sel=bin2hex(random_bytes(12)); $val=bin2hex(random_bytes(32));
  $q=db()->prepare('INSERT INTO remember_tokens(user_id,selector,validator_hash,expires_at,created_at) VALUES(?,?,?,DATE_ADD(NOW(),INTERVAL '.REMEMBER_DAYS.' DAY),NOW())');
  $q->execute([$uid,$sel,hash('sha256',$val)]);
  remember_set_cookie($sel.':'.$val,time()+REMEMBER_DAYS*86400);
  if(random_int(1,50)===1) db()->exec('DELETE FROM remember_tokens WHERE expires_at<NOW()'); // dọn token hết hạn
}
function remember_forget(): void {
  $c=(string)($_COOKIE[REMEMBER_COOKIE]??'');
  if($c!==''){
    $sel=explode(':',$c,2)[0];
    if(preg_match('/^[a-f0-9]{24}$/',$sel)){
      try{ $q=db()->prepare('DELETE FROM remember_tokens WHERE selector=?'); $q->execute([$sel]); }catch(Throwable $e){}
    }
    remember_set_cookie('',time()-42000);
  }
}
function remember_autologin(): void {
  if(isset($_SESSION['user'])) return;
  $c=(string)($_COOKIE[REMEMBER_COOKIE]??'');
  if(!preg_match('/^([a-f0-9]{24}):([a-f0-9]{64})$/',$c,$m)) return;
  try {
      $q=db()->prepare('SELECT t.validator_hash,u.id,u.username,u.is_owner FROM remember_tokens t JOIN users u ON u.id=t.user_id WHERE t.selector=? AND t.expires_at>NOW()');
    $q->execute([$m[1]]); $row=$q->fetch();
    if(!$row || !hash_equals((string)$row['validator_hash'],hash('sha256',$m[2]))){
      if($row){ $d=db()->prepare('DELETE FROM remember_tokens WHERE selector=?'); $d->execute([$m[1]]); }
      remember_set_cookie('',time()-42000); return;
    }
    session_regenerate_id(true);
    $_SESSION['user']=['id'=>(int)$row['id'],'username'=>$row['username'],'is_owner'=>(bool)$row['is_owner']];
  } catch(Throwable $e){ /* lỗi DB: bỏ qua, người dùng chỉ cần đăng nhập lại */ }
}
remember_autologin();

// Tường của $id có cho người khác viết lên không (profiles.wall_open, mặc định 1)
function wall_open(int $id): bool {
  $q=db()->prepare('SELECT wall_open FROM profiles WHERE uid=?'); $q->execute([$id]); $v=$q->fetchColumn(); return $v===false || (int)$v===1;
}

function has_profile(int $id): bool {
  $q=db()->prepare('SELECT 1 FROM profiles WHERE uid=?'); $q->execute([$id]); return (bool)$q->fetch();
}

// Tên tài khoản (tên hiển thị): 2–17 ký tự; chữ cái Latin (gồm tiếng Việt có dấu), số 0–9, dấu cách, _ . -
// Không nhận emoji. Chuẩn hóa NFKC để dấu tiếng Việt luôn ở dạng dựng sẵn, nhờ đó đếm ký tự đúng.
// Tiểu sử: tối đa 255 ký tự (tính theo ký tự Unicode), chữ Việt có dấu, số, emoji, dấu câu đều được.
// Chuẩn hóa NFC để dấu tiếng Việt luôn ở dạng dựng sẵn; bỏ ký tự điều khiển và ký tự đảo chiều chữ.
const BIO_MAX=255;
function normalize_bio(string $s): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_C); if($n!==false) $s=$n; }
  $s=str_replace(["\r\n","\r"],"\n",$s);
  $s=preg_replace('/[\x{0000}-\x{0009}\x{000B}-\x{001F}\x{007F}-\x{009F}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u','',$s);
  $s=preg_replace('/[ \t]+/u',' ',(string)$s);
  $s=preg_replace('/ ?\n ?/u',"\n",(string)$s);
  $s=preg_replace('/\n{3,}/u',"\n\n",(string)$s);
  return trim((string)$s);
}

// Chú thích tin nhắn riêng: 1 dòng, tối đa 30 ký tự Unicode, chữ Việt có dấu/emoji đều được
const CAP_MAX=30;
function normalize_caption(string $s): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_C); if($n!==false) $s=$n; }
  $s=preg_replace('/[\r\n\t]+/u',' ',$s);
  $s=preg_replace('/[\x{0000}-\x{001F}\x{007F}-\x{009F}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u','',(string)$s);
  $s=preg_replace('/ {2,}/u',' ',(string)$s);
  return trim((string)$s);
}

const HANDLE_MIN=2;
const HANDLE_MAX=17;
function normalize_handle(string $h): string {
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($h,Normalizer::FORM_KC); if($n!==false) $h=$n; }
  return $h;
}
function valid_handle(string $h): bool {
  $len=mb_strlen($h,'UTF-8');
  if($len<HANDLE_MIN||$len>HANDLE_MAX) return false;
  if($h!==trim($h)||strpos($h,'  ')!==false) return false;
  return preg_match('/^(?:(?=\p{L})\p{Latin}|[0-9 _.\-])+$/u',$h)===1 && preg_match('/\p{L}/u',$h)===1;
}

// ===== Nhóm =====
// Tên nhóm: 2–50 ký tự; chữ cái Latin (gồm tiếng Việt có dấu), số 0–9, dấu cách, _ -  (không emoji, không ký hiệu khác)
const GROUP_NAME_MIN=2;
const GROUP_NAME_MAX=50;
const GROUP_CREATE_MAX=10; // mỗi người tạo tối đa 10 nhóm (tính theo creator_uid, rời nhóm không làm mất lượt)
function normalize_group_name(string $s): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_KC); if($n!==false) $s=$n; }
  $s=preg_replace('/ {2,}/',' ',$s);
  return trim((string)$s);
}
function valid_group_name(string $s): bool {
  $len=mb_strlen($s,'UTF-8');
  if($len<GROUP_NAME_MIN||$len>GROUP_NAME_MAX) return false;
  return preg_match('/^(?:(?=\p{L})\p{Latin}|[0-9 _\-])+$/u',$s)===1;
}
// Mô tả nhóm: tối đa 500 ký tự Unicode, tiếng Việt có dấu / số / emoji / xuống dòng đều được (cùng cách chuẩn hóa như tiểu sử)
const GROUP_DESC_MAX=500;
function normalize_group_desc(string $s): ?string {
  $n=normalize_bio($s);
  if($n===null||mb_strlen($n,'UTF-8')>GROUP_DESC_MAX) return null;
  return $n;
}
// ===== Hashtag và nhắc đến (@) =====
// Nội dung bài/bình luận vẫn chỉ nhận số 0–9 và emoji, TRỪ hai loại "thẻ" sau (mọi chữ khác vẫn bị từ chối):
//  - #hashtag: # + chữ cái Latin (có dấu tiếng Việt) / số / _ ; tối đa 30 ký tự sau dấu #; tối đa 3 hashtag khác nhau mỗi bài viết (không phân biệt hoa thường). Chỉ dùng ở bài viết.
//  - @tên: @ + tên tài khoản có thật (so khớp dài nhất, không phân biệt hoa thường, phân biệt dấu); tối đa 10 người mỗi nội dung. Dùng ở bài viết và bình luận.
// Cách kiểm tra: thay mỗi thẻ hợp lệ bằng "0" rồi đưa phần còn lại qua valid_text() như cũ.
const TAG_MAX_LEN=30;
const POST_TAG_MAX=3;
const MENTION_MAX=10;

// ===== Giới hạn theo ngày (chỉnh các hằng số này; đặt 0 = không giới hạn) =====
// "Ngày" tính theo múi giờ của MySQL (cùng với NOW()), đặt lại lúc 00:00.
const LIMIT_POSTS_PER_DAY=2;     // số bài viết (kể cả bài chia sẻ) mỗi tài khoản được tạo trong ngày
const LIMIT_COMMENTS_PER_DAY=2; // số bình luận (kể cả trả lời) mỗi tài khoản được tạo trong ngày
const LIMIT_REGISTER_PER_DAY=1;  // tổng số tài khoản mới được tạo trong ngày (toàn hệ thống)
// Đếm số dòng của $table do $uid tạo từ 00:00 hôm nay; vượt giới hạn thì trả lỗi 429
function check_daily_limit(string $table,int $uid,int $limit,string $what): void {
  if($limit<=0) return;
  $q=db()->prepare('SELECT COUNT(*) FROM '.$table.' WHERE uid=? AND created_at>=CURDATE()'); $q->execute([$uid]);
  if((int)$q->fetchColumn()>=$limit) json_out(['ok'=>false,'code'=>'daily_limit','error'=>'Bạn đã đạt giới hạn '.$limit.' '.$what.' mỗi ngày. Hãy quay lại vào ngày mai.'],429);
}
// ===== Tự động xóa tài khoản "trắng" (chỉnh hằng số này; đặt 0 = tắt) =====
// Tài khoản trắng = đã tạo quá BLANK_ACCOUNT_HOURS giờ mà CHƯA TỪNG có hoạt động nào: đăng bài / chia sẻ, bình luận, thả tim (bài hoặc bình luận),
// tham gia hoặc tạo nhóm, chat chung, nhắn tin riêng (gửi hoặc nhận), theo dõi / được theo dõi, hoặc có người viết lên tường của mình.
// Không bao giờ xóa tài khoản chủ (is_owner=1). Tối thiểu 24 giờ (nhỏ hơn sẽ được nâng lên 24) để việc xóa không làm "trả lại" hạn mức LIMIT_REGISTER_PER_DAY trong cùng ngày.
const BLANK_ACCOUNT_HOURS=72;   // số giờ kể từ lúc tạo tài khoản; ví dụ 24 = 1 ngày, 168 = 7 ngày
const BLANK_PURGE_BATCH=100;    // tối đa số tài khoản xóa mỗi lần dọn
const BLANK_PURGE_ODDS=50;      // dọn ngẫu nhiên khoảng 1 lần / BLANK_PURGE_ODDS yêu cầu (1 = mọi yêu cầu)
function purge_blank_accounts(): void {
  if(BLANK_ACCOUNT_HOURS<=0) return;
  if(BLANK_PURGE_ODDS>1 && random_int(1,BLANK_PURGE_ODDS)!==1) return;
  $h=max(24,(int)BLANK_ACCOUNT_HOURS);
  $sql='DELETE FROM users WHERE is_owner=0 AND created_at<DATE_SUB(NOW(),INTERVAL '.$h.' HOUR)'
   .' AND NOT EXISTS(SELECT 1 FROM posts x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM posts x WHERE x.wall_uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM comments x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM likes x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM comment_reactions x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM group_members x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM user_groups x WHERE x.owner_uid=users.id OR x.creator_uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM chat x WHERE x.uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM messages x WHERE x.from_uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM messages x WHERE x.to_uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM follows x WHERE x.follower_uid=users.id)'
   .' AND NOT EXISTS(SELECT 1 FROM follows x WHERE x.followee_uid=users.id)'
   .' LIMIT '.max(1,(int)BLANK_PURGE_BATCH);
  try { db()->exec($sql); } catch(Throwable $e){ /* dọn không được thì bỏ qua, không ảnh hưởng yêu cầu hiện tại */ }
}
function is_tagch(string $c): bool {
  return $c!=='' && preg_match('/^(?:(?=\p{L})\p{Latin}|[0-9_])$/u',$c)===1;
}
function rich_glen(string $s): int {
  if(function_exists('grapheme_strlen')){ $n=grapheme_strlen($s); if($n!==false&&$n!==null) return (int)$n; }
  return (int)preg_match_all('/\X/u',$s);
}
function tag_key(string $tok): string { return mb_strtolower(normalize_handle($tok),'UTF-8'); }
// Tìm tên tài khoản dài nhất bắt đầu ngay sau dấu @ tại vị trí $i của mảng ký tự $a. Trả về ['len'=>số ký tự,'uid'=>id] hoặc null
function find_mention(array $a,int $i,int $n): ?array {
  $maxL=min(HANDLE_MAX,$n-$i-1);
  if($maxL<HANDLE_MIN) return null;
  $cands=[];
  for($L=$maxL;$L>=HANDLE_MIN;$L--) $cands[$L]=mb_strtolower(normalize_handle(implode('',array_slice($a,$i+1,$L))),'UTF-8');
  $keys=array_values(array_unique($cands));
  $q=db()->prepare('SELECT uid,handle_key FROM profiles WHERE handle_key IN ('.implode(',',array_fill(0,count($keys),'?')).')');
  $q->execute($keys);
  $map=[]; foreach($q->fetchAll() as $r) $map[(string)$r['handle_key']]=(int)$r['uid'];
  foreach($cands as $L=>$key){
    if(!isset($map[$key])) continue;
    $nx=$a[$i+1+$L]??'';
    if($nx==='' || !is_tagch($nx)) return ['len'=>$L,'uid'=>$map[$key]];
  }
  return null;
}
// Phân tích nội dung có thẻ. Trả về ['plain'=>chuỗi đã thay thẻ bằng "0",'tags'=>[khóa],'ments'=>[uid]] hoặc ['err'=>thông báo]
function parse_rich(string $text,bool $allowTags): array {
  $a=preg_split('//u',$text,-1,PREG_SPLIT_NO_EMPTY);
  if($a===false) return ['err'=>'Nội dung không hợp lệ'];
  $n=count($a); $plain=''; $tags=[]; $ments=[]; $last=''; $i=0;
  while($i<$n){
    $ch=$a[$i];
    if($ch==='#' && $allowTags && !is_tagch($last)){
      $j=$i+1; $tok=[];
      while($j<$n && is_tagch($a[$j])){ $tok[]=$a[$j]; $j++; }
      $t=implode('',$tok);
      if($t!=='' && preg_match('/[\p{L}0-9]/u',$t)===1){
        if(count($tok)>TAG_MAX_LEN) return ['err'=>'Hashtag tối đa '.TAG_MAX_LEN.' ký tự.'];
        $tags[tag_key($t)]=1;
        if(count($tags)>POST_TAG_MAX) return ['err'=>'Mỗi bài viết tối đa '.POST_TAG_MAX.' hashtag.'];
        $plain.='0'; $last=$a[$j-1]; $i=$j; continue;
      }
    } elseif($ch==='@' && !is_tagch($last)){
      $m=find_mention($a,$i,$n);
      if($m){
        $ments[$m['uid']]=1;
        if(count($ments)>MENTION_MAX) return ['err'=>'Chỉ nhắc đến tối đa '.MENTION_MAX.' người trong một nội dung.'];
        $plain.='0'; $last=$a[$i+$m['len']]; $i+=1+$m['len']; continue;
      }
    }
    $plain.=$ch; $last=$ch; $i++;
  }
  return ['plain'=>$plain,'tags'=>array_map('strval',array_keys($tags)),'ments'=>array_map('intval',array_keys($ments))];
}
// Kiểm tra nội dung bài viết / bình luận có thẻ. Trả về mảng kết quả của parse_rich hoặc chuỗi lỗi
function rich_check(string $text,int $max,bool $allowTags) {
  if(!preg_match('//u',$text) || rich_glen($text)>$max) return 'Nội dung không hợp lệ';
  $r=parse_rich($text,$allowTags);
  if(isset($r['err'])) return $r['err'];
  if(!valid_text($r['plain'],$max)) return 'Nội dung không hợp lệ';
  return $r;
}
// Lưu người được nhắc đến. $kind: 'post' | 'comment'. Bỏ qua chính mình; bài trong nhóm chỉ báo cho thành viên nhóm.
// $replace=true (sửa bài): xóa người không còn được nhắc, người mới được thêm với thời điểm hiện tại (người cũ giữ nguyên để không báo lại)
function save_mentions(string $kind,int $refId,array $uids,int $from,?int $groupId,bool $replace=false): void {
  $tbl=$kind==='post'?'post_mentions':'comment_mentions'; $col=$kind==='post'?'post_id':'comment_id';
  $keep=[];
  foreach($uids as $u){
    $u=(int)$u;
    if($u===$from) continue;
    if($groupId!==null && group_role($groupId,$u)===null) continue;
    $keep[]=$u;
  }
  $pdo=db();
  if($replace){
    if($keep){ $q=$pdo->prepare("DELETE FROM $tbl WHERE $col=? AND uid NOT IN (".implode(',',array_fill(0,count($keep),'?')).')'); $q->execute(array_merge([$refId],$keep)); }
    else { $q=$pdo->prepare("DELETE FROM $tbl WHERE $col=?"); $q->execute([$refId]); }
  }
  foreach($keep as $u){ $q=$pdo->prepare("INSERT IGNORE INTO $tbl($col,uid,from_uid,created_at) VALUES(?,?,?,NOW())"); $q->execute([$refId,$u,$from]); }
}
// Người này có xem được nội dung nhóm công khai không (nhóm công khai và không bị cấm). Chỉ dùng cho nhóm có privacy='public'
function public_group_visible(int $gid,int $uid): bool {
  $q=db()->prepare("SELECT 1 FROM user_groups WHERE id=? AND privacy='public'"); $q->execute([$gid]);
  return (bool)$q->fetch() && !group_banned($gid,$uid);
}
// Vai trò của người dùng trong nhóm: 'admin' | 'member' | null (không phải thành viên)
function group_role(int $gid,int $uid): ?string {
  $q=db()->prepare('SELECT role FROM group_members WHERE group_id=? AND uid=?'); $q->execute([$gid,$uid]);
  $r=$q->fetchColumn(); return $r===false?null:(string)$r;
}
function group_owner(int $gid): ?int {
  $q=db()->prepare('SELECT owner_uid FROM user_groups WHERE id=?'); $q->execute([$gid]);
  $r=$q->fetchColumn(); return $r===false?null:(int)$r;
}
function group_banned(int $gid,int $uid): bool {
  $q=db()->prepare('SELECT 1 FROM group_bans WHERE group_id=? AND uid=?'); $q->execute([$gid,$uid]); return (bool)$q->fetch();
}
// id nhóm của bài viết (null = bài ở Bảng tin / tường cá nhân hoặc bài không tồn tại)
function post_group(int $pid): ?int {
  $q=db()->prepare('SELECT group_id FROM posts WHERE id=?'); $q->execute([$pid]); $r=$q->fetchColumn();
  return ($r===false||$r===null)?null:(int)$r;
}
// Bài viết nhóm chỉ thành viên mới được xem / thích / bình luận
function can_see_post(int $pid,int $uid): bool {
  $q=db()->prepare('SELECT group_id FROM posts WHERE id=?'); $q->execute([$pid]); $r=$q->fetch();
  if(!$r) return false;
  if($r['group_id']===null) return true;
  return group_role((int)$r['group_id'],$uid)!==null;
}
// Lưu bài được: bài ở Bảng tin / tường, bài trong nhóm mình tham gia, hoặc nhóm công khai (chưa tham gia vẫn lưu được) mà mình không bị cấm
function can_save_post(int $pid,int $uid): bool {
  $q=db()->prepare('SELECT group_id FROM posts WHERE id=?'); $q->execute([$pid]); $r=$q->fetch();
  if(!$r) return false;
  if($r['group_id']===null) return true;
  $gid=(int)$r['group_id'];
  if(group_role($gid,$uid)!==null) return true;
  $q=db()->prepare("SELECT 1 FROM user_groups g WHERE g.id=? AND g.privacy='public' AND NOT EXISTS (SELECT 1 FROM group_bans b WHERE b.group_id=g.id AND b.uid=?)"); $q->execute([$gid,$uid]);
  return (bool)$q->fetchColumn();
}
// Quyền ghim: bài trong nhóm => quản trị viên nhóm; bài ở tường cá nhân => chủ tường (wall_uid, hoặc tác giả nếu bài không đăng lên tường người khác)
// Trả về ['group',id] | ['wall',uid] | ['deny',0] | null (bài không tồn tại)
function pin_scope(int $pid,int $uid): ?array {
  $q=db()->prepare('SELECT uid,wall_uid,group_id FROM posts WHERE id=?'); $q->execute([$pid]); $r=$q->fetch();
  if(!$r) return null;
  if($r['group_id']!==null){ $g=(int)$r['group_id']; return group_role($g,$uid)==='admin' ? ['group',$g] : ['deny',0]; }
  $w=$r['wall_uid']!==null?(int)$r['wall_uid']:(int)$r['uid'];
  return $w===$uid ? ['wall',$w] : ['deny',0];
}
// Quyền bật / tắt bình luận của một bài: tác giả, chủ tường (bài ở tường cá nhân) hoặc quản trị viên nhóm (bài trong nhóm)
// Trả về true | false (không có quyền) | null (bài không tồn tại)
function cmoff_can(int $pid,int $uid): ?bool {
  $q=db()->prepare('SELECT uid,wall_uid,group_id FROM posts WHERE id=?'); $q->execute([$pid]); $r=$q->fetch();
  if(!$r) return null;
  if((int)$r['uid']===$uid) return true;
  if($r['group_id']!==null) return group_role((int)$r['group_id'],$uid)==='admin';
  return $r['wall_uid']!==null && (int)$r['wall_uid']===$uid;
}
// Bài đã tắt bình luận chưa (bài không tồn tại => false)
function post_cm_off(int $pid): bool {
  $q=db()->prepare('SELECT comments_off FROM posts WHERE id=?'); $q->execute([$pid]);
  return (int)$q->fetchColumn()===1;
}
// Rời nhóm. Nếu người tạo rời đi thì chuyển quyền người tạo cho quản trị viên (hoặc thành viên) lâu năm nhất; hết người thì xóa nhóm
function leave_group(int $gid,int $uid): void {
  $pdo=db(); $pdo->beginTransaction();
  try{
    $q=$pdo->prepare('DELETE FROM group_members WHERE group_id=? AND uid=?'); $q->execute([$gid,$uid]);
    $q=$pdo->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?'); $q->execute([$gid,$uid]);
    $q=$pdo->prepare('SELECT uid FROM group_members WHERE group_id=? ORDER BY role=\'admin\' DESC, created_at ASC, uid ASC LIMIT 1'); $q->execute([$gid]);
    $next=$q->fetchColumn();
    if($next===false){
      $q=$pdo->prepare('DELETE FROM user_groups WHERE id=?'); $q->execute([$gid]);
    } elseif(group_owner($gid)===$uid){
      $q=$pdo->prepare('UPDATE user_groups SET owner_uid=? WHERE id=?'); $q->execute([(int)$next,$gid]);
      $q=$pdo->prepare('UPDATE group_members SET role=\'admin\' WHERE group_id=? AND uid=?'); $q->execute([$gid,(int)$next]);
    }
    $pdo->commit();
  } catch(Throwable $e){ if($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}

// ===== Trợ lý ảo: giới hạn plugin =====
const ASSIST_MAX_TEAM=3;          // số trợ lý tối đa mỗi người (Assistant Team); chỉnh số này để đổi giới hạn
const ASSIST_DEFAULT_NAME='Asi-93';   // tên trợ lý mặc định (trưởng nhóm) được tạo cho người chưa có trợ lý nào
const ASSIST_NAME_MAX=24;         // ký tự tối đa của tên trợ lý
const ASSIST_ROLE_MAX=120;        // ký tự tối đa của mô tả nhiệm vụ trợ lý
const ASSIST_MAX_PLUGINS=30;      // số plugin tối đa MỖI TRỢ LÝ
const ASSIST_CODE_MAX=60000;      // byte mã tối đa mỗi plugin
function normalize_plugin_name(string $s): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_C); if($n!==false) $s=$n; }
  $s=preg_replace('/\s+/u',' ',$s);
  return trim((string)$s);
}
function valid_plugin_name(string $s): bool {
  $len=mb_strlen($s,'UTF-8');
  return $len>=1 && $len<=40 && preg_match('/^[\p{L}\p{N} _.\-]+$/u',$s)===1;
}

// ===== Đội trợ lý (Assistant Team) =====
// Mỗi người có 1..ASSIST_MAX_TEAM trợ lý, đúng MỘT trưởng nhóm (assistants.is_leader=1, các trợ lý khác NULL; UNIQUE(uid,is_leader)).
// Máy chủ chỉ lưu danh sách trợ lý; việc trợ lý nhắn tin / giao việc cho nhau xảy ra hoàn toàn ở trình duyệt (index.html), máy chủ không chạy mã và không chuyển tin.
function valid_assistant_name(string $s): bool {
  $len=mb_strlen($s,'UTF-8');
  return $len>=1 && $len<=ASSIST_NAME_MAX && preg_match('/^[\p{L}\p{N} _.\-]+$/u',$s)===1;
}
// Một dòng: NFC, bỏ ký tự điều khiển và ký tự đảo chiều chữ; null nếu không phải UTF-8 hoặc dài quá $max ký tự.
function normalize_oneline(string $s,int $max): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_C); if($n!==false) $s=$n; }
  $s=(string)preg_replace('/[\p{Cc}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u',' ',$s);
  $s=trim((string)preg_replace('/\s+/u',' ',$s));
  return mb_strlen($s,'UTF-8')>$max ? null : $s;
}
// Ảnh đại diện trợ lý: một emoji (cho phép chuỗi ghép như 👨‍💻). Rỗng => 🤖. Không nhận chữ, số, khoảng trắng, ký tự điều khiển hay < > & " ' ` \
function normalize_assistant_avatar(string $s): ?string {
  $s=trim($s);
  if($s==='') return '🤖';
  if(!preg_match('//u',$s) || mb_strlen($s,'UTF-8')>12) return null;
  return preg_match('/^[^\p{L}\p{N}\p{Z}\p{Cc}<>&"\'`\\\\]+$/u',$s)===1 ? $s : null;
}
// Danh sách trợ lý của người dùng (cũ -> mới). Chưa có thì tạo trợ lý mặc định làm trưởng nhóm; nếu vì lý do nào đó không có trưởng nhóm thì chọn trợ lý cũ nhất.
function team_load(int $uid): array {
  $sel=function() use($uid){ $q=db()->prepare('SELECT id,name,avatar,role_desc,is_leader FROM assistants WHERE uid=? ORDER BY id ASC'); $q->execute([$uid]); return $q->fetchAll(); };
  $rows=$sel();
  if(!$rows){
    try{ $q=db()->prepare('INSERT INTO assistants(uid,name,avatar,role_desc,is_leader,created_at) VALUES(?,?,?,?,1,NOW())'); $q->execute([$uid,ASSIST_DEFAULT_NAME,'🤖','']); }
    catch(PDOException $e){ if($e->getCode()!=='23000') throw $e; }   // yêu cầu song song đã tạo rồi
    $rows=$sel();
  }
  $has=false; foreach($rows as $r){ if((int)$r['is_leader']===1){ $has=true; break; } }
  if(!$has && $rows){
    try{ $q=db()->prepare('UPDATE assistants SET is_leader=1 WHERE id=? AND uid=?'); $q->execute([(int)$rows[0]['id'],$uid]); }catch(PDOException $e){ if($e->getCode()!=='23000') throw $e; }
    $rows=$sel();
  }
  $out=[];
  foreach($rows as $r) $out[]=['id'=>(string)$r['id'],'name'=>(string)$r['name'],'avatar'=>(string)$r['avatar'],'role'=>(string)$r['role_desc'],'leader'=>(int)$r['is_leader']===1?1:0];
  return $out;
}

// ===== Cửa hàng plugin (Plugins Store) =====
// Máy chủ chỉ lưu và phát lại VĂN BẢN mã plugin; không bao giờ chạy nó. Người cài nhận một bản sao vào assistant_plugins của mình
// và nó chạy trong khung cách ly ở trình duyệt, giống plugin tự viết.
const STORE_MIN_ACCOUNT_DAYS=7;   // tuổi tài khoản tối thiểu để được đăng plugin (chủ trang không bị giới hạn)
const STORE_MAX_PUBLISHED=10;     // số plugin tối đa mỗi người được đăng
const STORE_PUBLISH_PER_DAY=5;    // số plugin tối đa mỗi người đăng/cập nhật trong một ngày
const STORE_DESC_MAX=200;         // ký tự mô tả tối đa
// Điều kiện đăng: là chủ trang, hoặc đã có hồ sơ và tài khoản đủ STORE_MIN_ACCOUNT_DAYS ngày tuổi. Trả về [được phép?, lý do nếu không].
function store_eligibility(array $user): array {
  if(!empty($user['is_owner'])) return [true,''];
  $uid=(int)$user['id'];
  if(!has_profile($uid)) return [false,'Hãy tạo hồ sơ (tên hiển thị) trước khi đăng plugin lên cửa hàng.'];
  $q=db()->prepare('SELECT DATEDIFF(NOW(),created_at) FROM users WHERE id=?'); $q->execute([$uid]); $age=(int)$q->fetchColumn();
  if($age<STORE_MIN_ACCOUNT_DAYS) return [false,'Tài khoản cần đủ '.STORE_MIN_ACCOUNT_DAYS.' ngày tuổi mới được đăng plugin (hiện mới '.$age.' ngày).'];
  return [true,''];
}
// Mô tả: một dòng, NFC, bỏ ký tự điều khiển và ký tự đảo chiều chữ; null nếu không phải UTF-8 hoặc quá dài.
function normalize_store_desc(string $s): ?string {
  if(!preg_match('//u',$s)) return null;
  if(class_exists('Normalizer')){ $n=Normalizer::normalize($s,Normalizer::FORM_C); if($n!==false) $s=$n; }
  $s=(string)preg_replace('/[\p{Cc}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u',' ',$s);
  $s=trim((string)preg_replace('/\s+/u',' ',$s));
  return mb_strlen($s,'UTF-8')>STORE_DESC_MAX ? null : $s;
}

try {
 purge_blank_accounts();
 if($action==='register' || $action==='login') {
   $u=trim((string)($b['username']??'')); $p=(string)($b['password']??'');
   if(!preg_match('/^[a-zA-Z0-9_]{3,24}$/',$u) || strlen($p)<8 || strlen($p)>200) json_out(['ok'=>false,'error'=>'Tên đăng nhập 3–24 ký tự (chữ, số, _) và mật khẩu từ 8 ký tự.'],422);
   if($action==='register') {
     if(LIMIT_REGISTER_PER_DAY>0){
       $q=db()->query('SELECT COUNT(*) FROM users WHERE created_at>=CURDATE()');
       if((int)$q->fetchColumn()>=LIMIT_REGISTER_PER_DAY) json_out(['ok'=>false,'code'=>'daily_limit','error'=>'Hôm nay hệ thống đã đạt giới hạn số tài khoản mới. Vui lòng quay lại vào ngày mai.'],429);
     }
     $hash=password_hash($p,PASSWORD_DEFAULT);
     try {$q=db()->prepare('INSERT INTO users(username,password_hash,created_at) VALUES(?,?,NOW())');$q->execute([$u,$hash]);$id=(int)db()->lastInsertId();}
     catch(PDOException $e){if($e->getCode()==='23000') json_out(['ok'=>false,'error'=>'Tên đăng nhập đã được sử dụng.'],409);throw $e;}
   } else { $q=db()->prepare('SELECT id,username,password_hash,is_owner FROM users WHERE username=?');$q->execute([$u]);$row=$q->fetch();if(!$row||!password_verify($p,$row['password_hash']))json_out(['ok'=>false,'error'=>'Tên đăng nhập hoặc mật khẩu không đúng.'],401);$id=(int)$row['id']; }
   session_regenerate_id(true);$q=db()->prepare('SELECT id,username,is_owner FROM users WHERE id=?');$q->execute([$id]);$row=$q->fetch();$_SESSION['user']=['id'=>(int)$row['id'],'username'=>$row['username'],'is_owner'=>(bool)$row['is_owner']];
   remember_forget(); if(!empty($b['remember'])){ try{ remember_issue((int)$row['id']); }catch(Throwable $e){ /* không tạo được token: vẫn đăng nhập bình thường */ } }
   json_out(['ok'=>true]);
 }
 if($action==='me'){ if(!isset($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(32)); json_out(['ok'=>true,'user'=>$_SESSION['user']??null,'csrf'=>$_SESSION['csrf']]); }
 if($action==='logout'){remember_forget();$_SESSION=[];if(ini_get('session.use_cookies')){$p=session_get_cookie_params();setcookie(session_name(),'',time()-42000,$p['path'],$p['domain'],$p['secure'],$p['httponly']);}session_destroy();json_out(['ok'=>true]);}
 $user=require_user(); $uid=(string)$user['id'];

 // ===== Trợ lý ảo: plugin của riêng người dùng =====
 // Máy chủ CHỈ lưu văn bản mã JavaScript; không bao giờ chạy nó. Mã được trả về đúng chủ và chạy trong iframe sandbox ở trình duyệt.
 if($action==='plugins'){
   session_write_close();
   // Trả về cả đội trợ lý lẫn plugin của mọi trợ lý trong một lần gọi (mỗi plugin kèm assistant_id)
   $team=team_load((int)$uid);
   $q=db()->prepare('SELECT id,assistant_id,name,code,enabled,store_id,store_ver,UNIX_TIMESTAMP(updated_at)*1000 AS ts FROM assistant_plugins WHERE uid=? ORDER BY created_at ASC,id ASC LIMIT 1000');
   $q->execute([$uid]); $rows=$q->fetchAll();
   foreach($rows as &$r){ $r['id']=(string)$r['id']; $r['assistant_id']=(string)$r['assistant_id']; $r['enabled']=(int)$r['enabled']; $r['ts']=(int)$r['ts']; $r['store_id']=$r['store_id']===null?'':(string)$r['store_id']; $r['store_ver']=(int)$r['store_ver']; } unset($r);
   json_out(['ok'=>true,'team'=>$team,'plugins'=>$rows,'limits'=>['max'=>ASSIST_MAX_PLUGINS,'code'=>ASSIST_CODE_MAX,'team'=>ASSIST_MAX_TEAM,'name'=>ASSIST_NAME_MAX,'role'=>ASSIST_ROLE_MAX]]);
 }
 // ===== Cửa hàng plugin: danh sách (không kèm mã; mã chỉ trả khi xem hoặc cài) =====
 if($action==='store_list'){
   session_write_close();
   [$can,$why]=store_eligibility($user);
   $q=db()->prepare('SELECT s.id,s.name,s.descr,s.ver,s.author_uid,COALESCE(p.handle,\'\') AS author,LENGTH(s.code) AS size,UNIX_TIMESTAMP(s.updated_at)*1000 AS ts,'
     .'(SELECT COUNT(*) FROM plugin_store_installs i WHERE i.store_id=s.id) AS installs,'
     .'(SELECT ap.store_ver FROM assistant_plugins ap WHERE ap.uid=? AND ap.store_id=s.id LIMIT 1) AS my_ver,'
     .'(SELECT ap.assistant_id FROM assistant_plugins ap WHERE ap.uid=? AND ap.store_id=s.id LIMIT 1) AS my_aid '
     .'FROM plugin_store s LEFT JOIN profiles p ON p.uid=s.author_uid WHERE s.status=\'active\' ORDER BY installs DESC,s.updated_at DESC,s.id DESC LIMIT 200');
   $q->execute([$uid,$uid]); $rows=$q->fetchAll();
   foreach($rows as &$r){
     $r['id']=(string)$r['id']; $r['author_uid']=(string)$r['author_uid']; $r['mine']=($r['author_uid']===$uid)?1:0;   // author_uid để bấm @tác giả mở tường cá nhân
     $r['ver']=(int)$r['ver']; $r['size']=(int)$r['size']; $r['ts']=(int)$r['ts']; $r['installs']=(int)$r['installs'];
     $r['my_ver']=$r['my_ver']===null?0:(int)$r['my_ver'];   // 0: chưa cài
     $r['my_aid']=$r['my_aid']===null?'':(string)$r['my_aid'];   // trợ lý đang giữ plugin này ('' nếu chưa cài). Mỗi plugin cửa hàng chỉ cài cho một trợ lý
   } unset($r);
   json_out(['ok'=>true,'items'=>$rows,'can_publish'=>$can,'why'=>$why,'limits'=>['desc'=>STORE_DESC_MAX,'min_days'=>STORE_MIN_ACCOUNT_DAYS,'max'=>STORE_MAX_PUBLISHED]]);
 }
 if($action==='snapshot'){
   // Chỉ đọc: nhả khóa phiên ngay để các yêu cầu đồng thời của cùng người dùng không phải xếp hàng chờ nhau
   session_write_close();
   // Nén gzip phản hồi (nếu máy chủ chưa tự nén) để tải nhanh hơn trên mạng di động
   if(!ini_get('zlib.output_compression') && function_exists('ob_gzhandler')) ob_start('ob_gzhandler');
 }
 if($_SERVER['REQUEST_METHOD']==='POST') {
   if(!hash_equals($_SESSION['csrf']??'',(string)($b['csrf']??''))) json_out(['ok'=>false,'error'=>'Yêu cầu không hợp lệ'],403);
   if($action==='changepw'){
     $old=(string)($b['old_password']??''); $new=(string)($b['new_password']??'');
     if($old==='' || strlen($old)>200) json_out(['ok'=>false,'error'=>'Mật khẩu hiện tại không đúng.'],422);
     if(strlen($new)<8 || strlen($new)>200) json_out(['ok'=>false,'error'=>'Mật khẩu mới phải từ 8 đến 200 ký tự.'],422);
     if(hash_equals($old,$new)) json_out(['ok'=>false,'error'=>'Mật khẩu mới phải khác mật khẩu hiện tại.'],422);
     $q=db()->prepare('SELECT password_hash FROM users WHERE id=?'); $q->execute([(int)$user['id']]); $row=$q->fetch();
     if(!$row || !password_verify($old,(string)$row['password_hash'])) json_out(['ok'=>false,'error'=>'Mật khẩu hiện tại không đúng.'],403);
     $q=db()->prepare('UPDATE users SET password_hash=? WHERE id=?'); $q->execute([password_hash($new,PASSWORD_DEFAULT),(int)$user['id']]);
     // Thu hồi mọi phiên "ghi nhớ đăng nhập" cũ (kể cả trên thiết bị khác), rồi cấp lại cho thiết bị này nếu đang dùng
     $had=(string)($_COOKIE[REMEMBER_COOKIE]??'')!=='';
     try{ $q=db()->prepare('DELETE FROM remember_tokens WHERE user_id=?'); $q->execute([(int)$user['id']]); }catch(Throwable $e){}
     session_regenerate_id(true);
     if($had){ try{ remember_issue((int)$user['id']); }catch(Throwable $e){} } else { remember_set_cookie('',time()-42000); }
     json_out(['ok'=>true]);
   }
   // ===== Đội trợ lý: tạo / sửa / đổi trưởng nhóm / xóa (chỉ chính người dùng, không trợ lý nào gọi được các API này) =====
   if($action==='assistant_save'){
     $aid=(int)($b['id']??0);
     $name=normalize_plugin_name((string)($b['name']??''));
     if($name===null||!valid_assistant_name($name))json_out(['ok'=>false,'error'=>'Tên trợ lý 1–'.ASSIST_NAME_MAX.' ký tự: chữ, số, dấu cách, _ . -'],422);
     $av=normalize_assistant_avatar((string)($b['avatar']??''));
     if($av===null)json_out(['ok'=>false,'error'=>'Ảnh đại diện của trợ lý phải là một emoji.'],422);
     $role=normalize_oneline((string)($b['role']??''),ASSIST_ROLE_MAX);
     if($role===null)json_out(['ok'=>false,'error'=>'Nhiệm vụ tối đa '.ASSIST_ROLE_MAX.' ký tự.'],422);
     team_load((int)$uid);   // bảo đảm đã có trợ lý mặc định (trưởng nhóm)
     $pdo=db();
     try{
       if($aid>0){
         $q=$pdo->prepare('UPDATE assistants SET name=?,avatar=?,role_desc=? WHERE id=? AND uid=?'); $q->execute([$name,$av,$role,$aid,$uid]);
         $q=$pdo->prepare('SELECT 1 FROM assistants WHERE id=? AND uid=?'); $q->execute([$aid,$uid]);
         if(!$q->fetch())json_out(['ok'=>false,'error'=>'Không tìm thấy trợ lý'],404);
       } else {
         // Khóa dòng người dùng để hai yêu cầu cùng lúc không vượt quá giới hạn
         $pdo->beginTransaction();
         $q=$pdo->prepare('SELECT id FROM users WHERE id=? FOR UPDATE'); $q->execute([$uid]);
         $q=$pdo->prepare('SELECT COUNT(*) FROM assistants WHERE uid=?'); $q->execute([$uid]);
         if((int)$q->fetchColumn()>=ASSIST_MAX_TEAM){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Đội của bạn đã đủ '.ASSIST_MAX_TEAM.' trợ lý. Hãy xóa bớt trước khi thêm.'],422); }
         $q=$pdo->prepare('INSERT INTO assistants(uid,name,avatar,role_desc,is_leader,created_at) VALUES(?,?,?,?,NULL,NOW())'); $q->execute([$uid,$name,$av,$role]);
         $aid=(int)$pdo->lastInsertId();
         $pdo->commit();
       }
     } catch(PDOException $e){
       if($pdo->inTransaction())$pdo->rollBack();
       if($e->getCode()==='23000')json_out(['ok'=>false,'error'=>'Bạn đã có trợ lý tên này'],409);
       throw $e;
     }
     json_out(['ok'=>true,'id'=>(string)$aid]);
   }
   if($action==='assistant_leader'){
     // Chuyển quyền trưởng nhóm: bỏ cờ của trưởng cũ rồi đặt cờ cho trợ lý được chọn trong cùng một giao dịch (UNIQUE(uid,is_leader) bảo đảm luôn chỉ có một trưởng)
     $aid=(int)($b['id']??0); $pdo=db();
     $pdo->beginTransaction();
     try{
       $q=$pdo->prepare('SELECT id FROM assistants WHERE id=? AND uid=? FOR UPDATE'); $q->execute([$aid,$uid]);
       if(!$q->fetch()){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Không tìm thấy trợ lý'],404); }
       $q=$pdo->prepare('UPDATE assistants SET is_leader=NULL WHERE uid=? AND is_leader=1'); $q->execute([$uid]);
       $q=$pdo->prepare('UPDATE assistants SET is_leader=1 WHERE id=? AND uid=?'); $q->execute([$aid,$uid]);
       $pdo->commit();
     } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
     json_out(['ok'=>true]);
   }
   if($action==='assistant_delete'){
     // Không xóa trợ lý cuối cùng; không xóa trưởng nhóm khi còn thành viên (phải chuyển quyền trước). Plugin của trợ lý bị xóa theo (khóa ngoại CASCADE)
     $aid=(int)($b['id']??0); $pdo=db();
     $pdo->beginTransaction();
     try{
       $q=$pdo->prepare('SELECT id,is_leader FROM assistants WHERE uid=? ORDER BY id FOR UPDATE'); $q->execute([$uid]); $rows=$q->fetchAll();
       $me=null; foreach($rows as $r){ if((int)$r['id']===$aid){ $me=$r; break; } }
       if(!$me){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Không tìm thấy trợ lý'],404); }
       if(count($rows)<=1){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Đội phải còn ít nhất một trợ lý.'],422); }
       if((int)$me['is_leader']===1){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Đây là trưởng nhóm. Hãy chuyển quyền trưởng nhóm cho trợ lý khác trước khi xóa.'],422); }
       $q=$pdo->prepare('DELETE FROM assistants WHERE id=? AND uid=?'); $q->execute([$aid,$uid]);
       $pdo->commit();
     } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
     json_out(['ok'=>true]);
   }
   if($action==='plugin_save'){
     // Tạo mới (không có id) hoặc cập nhật (có id) plugin của chính mình
     $pid=(int)($b['id']??0);
     $name=normalize_plugin_name((string)($b['name']??''));
     if($name===null||!valid_plugin_name($name))json_out(['ok'=>false,'error'=>'Tên plugin 1–40 ký tự: chữ, số, dấu cách, _ . -'],422);
     $code=(string)($b['code']??'');
     if(!preg_match('//u',$code))json_out(['ok'=>false,'error'=>'Mã plugin phải là văn bản UTF-8'],422);
     $code=str_replace("\r\n","\n",$code);
     if(trim($code)==='')json_out(['ok'=>false,'error'=>'Mã plugin đang trống'],422);
     if(strlen($code)>ASSIST_CODE_MAX)json_out(['ok'=>false,'error'=>'Mã plugin quá dài (tối đa '.ASSIST_CODE_MAX.' byte)'],422);
     $en=array_key_exists('enabled',$b)?(empty($b['enabled'])?0:1):1;
     try{
       if($pid>0){
         // store_id/store_ver phải đứng TRƯỚC code=?: MySQL gán từ trái sang phải nên IF(code=?,…) còn so với mã cũ (so sánh nhị phân vì cột dùng collation không phân biệt hoa/thường). Đổi mã thì plugin tách khỏi cửa hàng.
         $q=db()->prepare('UPDATE assistant_plugins SET store_id=IF(CAST(code AS BINARY)=CAST(? AS BINARY),store_id,NULL),store_ver=IF(CAST(code AS BINARY)=CAST(? AS BINARY),store_ver,NULL),name=?,code=?,enabled=?,updated_at=NOW() WHERE id=? AND uid=?'); $q->execute([$code,$code,$name,$code,$en,$pid,$uid]);
         $q=db()->prepare('SELECT 1 FROM assistant_plugins WHERE id=? AND uid=?'); $q->execute([$pid,$uid]);
         if(!$q->fetch())json_out(['ok'=>false,'error'=>'Không tìm thấy plugin'],404);
       } else {
         // Plugin mới thuộc về một trợ lý của chính người dùng (assistant_id); giới hạn ASSIST_MAX_PLUGINS tính theo từng trợ lý
         $asid=(int)($b['assistant_id']??0);
         $q=db()->prepare('SELECT 1 FROM assistants WHERE id=? AND uid=?'); $q->execute([$asid,$uid]);
         if(!$q->fetch())json_out(['ok'=>false,'error'=>'Không tìm thấy trợ lý'],404);
         $q=db()->prepare('SELECT COUNT(*) FROM assistant_plugins WHERE assistant_id=?'); $q->execute([$asid]);
         if((int)$q->fetchColumn()>=ASSIST_MAX_PLUGINS)json_out(['ok'=>false,'error'=>'Trợ lý này đã đạt tối đa '.ASSIST_MAX_PLUGINS.' plugin. Hãy xóa bớt trước khi thêm.'],422);
         $q=db()->prepare('INSERT INTO assistant_plugins(uid,assistant_id,name,code,enabled,created_at,updated_at) VALUES(?,?,?,?,?,NOW(),NOW())'); $q->execute([$uid,$asid,$name,$code,$en]);
         $pid=(int)db()->lastInsertId();
       }
     } catch(PDOException $e){ if($e->getCode()==='23000')json_out(['ok'=>false,'error'=>'Trợ lý này đã có plugin tên này'],409); throw $e; }
     json_out(['ok'=>true,'id'=>(string)$pid]);
   }
   // ===== Cửa hàng plugin: xem mã, đăng, cài, gỡ =====
   if($action==='store_get'){
     $q=db()->prepare('SELECT code FROM plugin_store WHERE id=? AND status=\'active\''); $q->execute([(int)($b['id']??0)]); $c=$q->fetchColumn();
     if($c===false)json_out(['ok'=>false,'error'=>'Plugin không còn trên cửa hàng'],404);
     json_out(['ok'=>true,'code'=>(string)$c]);
   }
   if($action==='store_publish'){
     // Đăng (hoặc cập nhật bản đã đăng của chính mình) từ một plugin trong trợ lý của mình
     [$can,$why]=store_eligibility($user);
     if(!$can)json_out(['ok'=>false,'code'=>'not_eligible','error'=>$why],403);
     $descr=normalize_store_desc((string)($b['descr']??''));
     if($descr===null)json_out(['ok'=>false,'error'=>'Mô tả tối đa '.STORE_DESC_MAX.' ký tự.'],422);
     if($descr==='')json_out(['ok'=>false,'error'=>'Hãy viết vài chữ mô tả plugin làm gì.'],422);
     $q=db()->prepare('SELECT id,name,code FROM assistant_plugins WHERE id=? AND uid=?'); $q->execute([(int)($b['plugin_id']??0),$uid]); $pl=$q->fetch();
     if(!$pl)json_out(['ok'=>false,'error'=>'Không tìm thấy plugin'],404);
     $q=db()->prepare('SELECT id,author_uid,status FROM plugin_store WHERE name=?'); $q->execute([$pl['name']]); $ex=$q->fetch();
     if($ex && (string)$ex['author_uid']!==$uid)json_out(['ok'=>false,'error'=>'Đã có người đăng plugin tên "'.$pl['name'].'" lên cửa hàng. Hãy đổi tên plugin của bạn rồi đăng lại.'],409);
     if($ex && $ex['status']!=='active' && !$user['is_owner'])json_out(['ok'=>false,'error'=>'Plugin này đã bị quản trị viên gỡ khỏi cửa hàng.'],403);
     if(!$user['is_owner']){
       $q=db()->prepare('SELECT COUNT(*) FROM plugin_store WHERE author_uid=? AND updated_at>=CURDATE()'); $q->execute([$uid]);
       if((int)$q->fetchColumn()>=STORE_PUBLISH_PER_DAY)json_out(['ok'=>false,'code'=>'daily_limit','error'=>'Hôm nay bạn đã đăng tối đa '.STORE_PUBLISH_PER_DAY.' plugin. Hãy quay lại vào ngày mai.'],429);
       if(!$ex){
         $q=db()->prepare('SELECT COUNT(*) FROM plugin_store WHERE author_uid=?'); $q->execute([$uid]);
         if((int)$q->fetchColumn()>=STORE_MAX_PUBLISHED)json_out(['ok'=>false,'error'=>'Bạn đã đăng tối đa '.STORE_MAX_PUBLISHED.' plugin. Hãy gỡ bớt trước khi đăng thêm.'],422);
       }
     }
     if($ex){
       // Mỗi plugin cửa hàng chỉ gắn với MỘT trợ lý của cùng một người (uq_ap_user_store): không cho gắn thêm vào plugin khác
       $q=db()->prepare('SELECT a.name FROM assistant_plugins ap JOIN assistants a ON a.id=ap.assistant_id WHERE ap.uid=? AND ap.store_id=? AND ap.id<>? LIMIT 1'); $q->execute([$uid,(int)$ex['id'],(int)$pl['id']]); $other=$q->fetchColumn();
       if($other!==false)json_out(['ok'=>false,'error'=>'Plugin này đã được gắn với một plugin khác của bạn (trợ lý “'.$other.'”). Mỗi plugin của cửa hàng chỉ dùng cho một trợ lý; hãy cập nhật từ plugin đó.'],409);
     }
     try{
       if($ex){
         // ver chỉ tăng khi mã đổi (đứng trước code=? vì lý do giống plugin_save)
         $q=db()->prepare('UPDATE plugin_store SET ver=IF(CAST(code AS BINARY)=CAST(? AS BINARY),ver,ver+1),descr=?,code=?,updated_at=NOW() WHERE id=?'); $q->execute([$pl['code'],$descr,$pl['code'],(int)$ex['id']]);
         $sid=(int)$ex['id'];
       } else {
         $q=db()->prepare('INSERT INTO plugin_store(author_uid,name,descr,code,ver,status,created_at,updated_at) VALUES(?,?,?,?,1,\'active\',NOW(),NOW())'); $q->execute([$uid,$pl['name'],$descr,$pl['code']]);
         $sid=(int)db()->lastInsertId();
       }
     } catch(PDOException $e){ if($e->getCode()==='23000')json_out(['ok'=>false,'error'=>'Tên plugin này vừa được đăng. Hãy đổi tên khác.'],409); throw $e; }
     $q=db()->prepare('SELECT ver FROM plugin_store WHERE id=?'); $q->execute([$sid]); $ver=(int)$q->fetchColumn();
     try{ $q=db()->prepare('UPDATE assistant_plugins SET store_id=?,store_ver=? WHERE id=? AND uid=?'); $q->execute([$sid,$ver,(int)$pl['id'],$uid]); }
     catch(PDOException $e){ if($e->getCode()==='23000')json_out(['ok'=>false,'error'=>'Plugin này đã được gắn với trợ lý khác của bạn.'],409); throw $e; }   // bản của tác giả được coi là "đã cài" đúng phiên bản vừa đăng
     json_out(['ok'=>true,'id'=>(string)$sid,'ver'=>$ver]);
   }
   if($action==='store_install'){
     // Cài mới = chép mã vào assistant_plugins của MỘT trợ lý mình chọn (assistant_id). Mỗi plugin cửa hàng chỉ cài cho một trợ lý trong đội:
     // đã cài rồi (ở bất kỳ trợ lý nào) = cập nhật bản đó lên phiên bản mới nhất (giữ nguyên bật/tắt), không tạo thêm bản cho trợ lý khác.
     $q=db()->prepare('SELECT id,name,code,ver FROM plugin_store WHERE id=? AND status=\'active\''); $q->execute([(int)($b['id']??0)]); $s=$q->fetch();
     if(!$s)json_out(['ok'=>false,'error'=>'Plugin không còn trên cửa hàng'],404);
     $sid=(int)$s['id']; $ver=(int)$s['ver'];
     $q=db()->prepare('SELECT ap.id,ap.name,ap.assistant_id,a.name AS aname FROM assistant_plugins ap JOIN assistants a ON a.id=ap.assistant_id WHERE ap.uid=? AND ap.store_id=? LIMIT 1'); $q->execute([$uid,$sid]); $cur=$q->fetch();
     if($cur){
       $q=db()->prepare('UPDATE assistant_plugins SET code=?,store_ver=?,updated_at=NOW() WHERE id=? AND uid=?'); $q->execute([$s['code'],$ver,(int)$cur['id'],$uid]);
       $name=(string)$cur['name']; $asid=(int)$cur['assistant_id']; $aname=(string)$cur['aname']; $updated=true;
     } else {
       $updated=false;
       $asid=(int)($b['assistant_id']??0);
       $q=db()->prepare('SELECT name FROM assistants WHERE id=? AND uid=?'); $q->execute([$asid,$uid]); $aname=$q->fetchColumn();
       if($aname===false)json_out(['ok'=>false,'error'=>'Không tìm thấy trợ lý'],404);
       $q=db()->prepare('SELECT COUNT(*) FROM assistant_plugins WHERE assistant_id=?'); $q->execute([$asid]);
       if((int)$q->fetchColumn()>=ASSIST_MAX_PLUGINS)json_out(['ok'=>false,'error'=>'Trợ lý “'.$aname.'” đã đạt tối đa '.ASSIST_MAX_PLUGINS.' plugin. Hãy xóa bớt trước khi cài thêm.'],422);
       $base=(string)$s['name']; $name=$base; $done=false;
       for($n=1;$n<=20 && !$done;$n++){
         if($n>1){ $suffix='-'.$n; $name=mb_substr($base,0,40-mb_strlen($suffix,'UTF-8'),'UTF-8').$suffix; }   // trùng tên với plugin của trợ lý này: thêm -2, -3…
         try{
           $q=db()->prepare('INSERT INTO assistant_plugins(uid,assistant_id,name,code,enabled,store_id,store_ver,created_at,updated_at) VALUES(?,?,?,?,1,?,?,NOW(),NOW())'); $q->execute([$uid,$asid,$name,$s['code'],$sid,$ver]);
           $done=true;
         } catch(PDOException $e){
           if($e->getCode()!=='23000')throw $e;
           // 23000 = trùng tên trong trợ lý, hoặc (cài song song) plugin cửa hàng này vừa được cài cho trợ lý khác
           $q=db()->prepare('SELECT a.name FROM assistant_plugins ap JOIN assistants a ON a.id=ap.assistant_id WHERE ap.uid=? AND ap.store_id=? LIMIT 1'); $q->execute([$uid,$sid]); $o=$q->fetchColumn();
           if($o!==false)json_out(['ok'=>false,'error'=>'Plugin này đã được cài cho trợ lý “'.$o.'”. Mỗi plugin của cửa hàng chỉ cài cho một trợ lý.'],409);
         }
       }
       if(!$done)json_out(['ok'=>false,'error'=>'Trợ lý này đã có plugin trùng tên. Hãy đổi tên plugin cũ rồi cài lại.'],409);
     }
     $q=db()->prepare('INSERT IGNORE INTO plugin_store_installs(store_id,uid,created_at) VALUES(?,?,NOW())'); $q->execute([$sid,$uid]);
     json_out(['ok'=>true,'name'=>$name,'ver'=>$ver,'assistant_id'=>(string)$asid,'assistant'=>(string)$aname,'updated'=>$updated]);
   }
   if($action==='store_unpublish'){
     // Tác giả: gỡ hẳn (bản đã cài của người khác vẫn dùng được, chỉ mất liên kết cửa hàng). Chủ trang: ẩn plugin của người khác.
     $sid=(int)($b['id']??0);
     $q=db()->prepare('SELECT author_uid FROM plugin_store WHERE id=?'); $q->execute([$sid]); $a=$q->fetchColumn();
     if($a===false)json_out(['ok'=>false,'error'=>'Plugin không còn trên cửa hàng'],404);
     if((string)$a===$uid){
       $q=db()->prepare('DELETE FROM plugin_store WHERE id=?'); $q->execute([$sid]);
       $q=db()->prepare('DELETE FROM plugin_store_installs WHERE store_id=?'); $q->execute([$sid]);
       $q=db()->prepare('UPDATE assistant_plugins SET store_id=NULL,store_ver=NULL WHERE store_id=?'); $q->execute([$sid]);
     } elseif(!empty($user['is_owner'])){
       $q=db()->prepare('UPDATE plugin_store SET status=\'hidden\' WHERE id=?'); $q->execute([$sid]);
     } else json_out(['ok'=>false,'error'=>'Bạn không có quyền gỡ plugin này'],403);
     json_out(['ok'=>true]);
   }
   if($action==='plugin_toggle'){
     $q=db()->prepare('UPDATE assistant_plugins SET enabled=? WHERE id=? AND uid=?'); $q->execute([empty($b['enabled'])?0:1,(int)($b['id']??0),$uid]);
     json_out(['ok'=>true]);
   }
   if($action==='plugin_delete'){
     $q=db()->prepare('DELETE FROM assistant_plugins WHERE id=? AND uid=?'); $q->execute([(int)($b['id']??0),$uid]);
     json_out(['ok'=>true]);
   }
   $c=(string)($b['collection']??'');$allowed=['profiles','posts','comments','likes','chat','dm','follows','notifs','groups','gmembers','gbans','ginvites','gadmininv','gjoin','ppins','pcoff','pmutes','psaves','creacts','feedseen','pviews'];if(!in_array($c,$allowed,true))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
   $d=$b['data']??[];if(!is_array($d))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
   if($action==='add'){
     if($c==='groups'){
       // Tạo nhóm: người tạo tự thành quản trị viên
       if(!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
       $name=normalize_group_name((string)($d['name']??''));
       if($name===null||!valid_group_name($name))json_out(['ok'=>false,'error'=>'Tên nhóm phải có '.GROUP_NAME_MIN.'–'.GROUP_NAME_MAX.' ký tự: chữ cái (có dấu tiếng Việt), số, dấu cách, - và _. Không dùng emoji hay ký hiệu khác.'],422);
       $privacy=(string)($d['privacy']??'public');
       if(!in_array($privacy,['public','private'],true))json_out(['ok'=>false,'error'=>'Chế độ nhóm không hợp lệ'],422);
       $desc=normalize_group_desc((string)($d['description']??''));
       if($desc===null)json_out(['ok'=>false,'error'=>'Mô tả nhóm tối đa '.GROUP_DESC_MAX.' ký tự.'],422);
       $pdo=db(); $pdo->beginTransaction();
       try{
         // Khóa dòng người dùng để hai yêu cầu tạo nhóm cùng lúc không vượt được giới hạn
         $q=$pdo->prepare('SELECT id FROM users WHERE id=? FOR UPDATE');$q->execute([$uid]);
         $q=$pdo->prepare('SELECT COUNT(*) FROM user_groups WHERE creator_uid=?');$q->execute([$uid]);
         if((int)$q->fetchColumn()>=GROUP_CREATE_MAX){ $pdo->rollBack(); json_out(['ok'=>false,'error'=>'Bạn chỉ được tạo tối đa '.GROUP_CREATE_MAX.' nhóm.'],403); }
         $q=$pdo->prepare('INSERT INTO user_groups(name,owner_uid,creator_uid,privacy,description,created_at) VALUES(?,?,?,?,?,NOW())');$q->execute([$name,$uid,$uid,$privacy,$desc]);
         $gid=(int)$pdo->lastInsertId();
         $q=$pdo->prepare('INSERT INTO group_members(group_id,uid,role,created_at) VALUES(?,?,\'admin\',NOW())');$q->execute([$gid,$uid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true,'id'=>(string)$gid]);
     }
     if($c==='ginvites'){
       // Mời vào nhóm: mọi thành viên đều mời được; không mời người đã ở trong nhóm hoặc đã bị cấm
       $gid=(int)($d['group']??0);$to=(int)($d['to']??0);
       if($gid<=0||$to<=0||$to===(int)$uid||!has_profile($to))json_out(['ok'=>false,'error'=>'Người được mời không hợp lệ'],422);
       if(group_role($gid,(int)$uid)===null)json_out(['ok'=>false,'error'=>'Chỉ thành viên nhóm mới mời được người khác'],403);
       if(group_role($gid,$to)!==null)json_out(['ok'=>false,'error'=>'Người này đã ở trong nhóm'],409);
       if(group_banned($gid,$to))json_out(['ok'=>false,'error'=>'Không thể mời người này vào nhóm'],403);
       $q=db()->prepare('INSERT IGNORE INTO group_invites(group_id,from_uid,to_uid,created_at) VALUES(?,?,?,NOW())');$q->execute([$gid,$uid,$to]);
       json_out(['ok'=>true]);
     }
     if($c==='gadmininv'){
       // Mời làm quản trị viên: chỉ quản trị viên mời được, người được mời phải đang là thành viên thường
       $gid=(int)($d['group']??0);$to=(int)($d['to']??0);
       if($gid<=0||$to<=0||$to===(int)$uid)json_out(['ok'=>false,'error'=>'Người được mời không hợp lệ'],422);
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới mời được làm quản trị viên'],403);
       $r=group_role($gid,$to);
       if($r===null)json_out(['ok'=>false,'error'=>'Người này không ở trong nhóm'],422);
       if($r==='admin')json_out(['ok'=>false,'error'=>'Người này đã là quản trị viên'],409);
       $q=db()->prepare('INSERT IGNORE INTO group_admin_invites(group_id,from_uid,to_uid,created_at) VALUES(?,?,?,NOW())');$q->execute([$gid,$uid,$to]);
       json_out(['ok'=>true]);
     }
     $text=(string)($d['text']??'');$max=$c==='posts'?200:100;
     // Bài chia sẻ (posts + share) được phép không kèm lời; còn lại luôn phải hợp lệ
     $isShare=$c==='posts' && isset($d['share']) && is_array($d['share']);
     $newId=null;
     $rich=null; // kết quả phân tích hashtag / @ (chỉ cho bài viết và bình luận)
     if(!($isShare && $text==='')){
       if($c==='posts'||$c==='comments'){
         $rich=rich_check($text,$max,$c==='posts');
         if(is_string($rich))json_out(['ok'=>false,'error'=>$rich],422);
       } elseif(!valid_text($text,$max))json_out(['ok'=>false,'error'=>'Nội dung không hợp lệ'],422);
     }
     if($c==='dm'){
       // Tin nhắn riêng: người nhận phải là tài khoản khác và đã có hồ sơ
       $to=(int)($d['to']??0);
       if($to<=0||$to===(int)$uid||!has_profile($to))json_out(['ok'=>false,'error'=>'Người nhận không hợp lệ'],422);
       $cap=null;
       if(isset($d['cap']) && $d['cap']!==''){
         $cap=normalize_caption((string)$d['cap']);
         if($cap===null||mb_strlen($cap,'UTF-8')>CAP_MAX)json_out(['ok'=>false,'error'=>'Chú thích tối đa '.CAP_MAX.' ký tự.'],422);
         if($cap==='')$cap=null;
       }
       // Tin do trợ lý ảo tự trả lời: d.auto = id tin nhắn đến đang được trả lời. Máy chủ tự kiểm tra, không tin giao diện
       $auto=null;
       if(isset($d['auto']) && $d['auto']!==''){
         $auto=(int)$d['auto'];
         $pr=db()->prepare('SELECT auto_reply FROM profiles WHERE uid=?');$pr->execute([$uid]);
         if((int)$pr->fetchColumn()!==1)json_out(['ok'=>false,'error'=>'Bạn chưa bật trợ lý ảo tự trả lời'],403);
         // Chỉ trả lời tin gửi ĐẾN mình từ đúng người nhận này, và tin đó không được là tin tự động (chống vòng lặp giữa hai trợ lý)
         $mq=db()->prepare('SELECT 1 FROM messages WHERE id=? AND to_uid=? AND from_uid=? AND auto_for IS NULL');$mq->execute([$auto,$uid,$to]);
         if(!$mq->fetchColumn())json_out(['ok'=>false,'error'=>'Tin cần trả lời không hợp lệ'],422);
         // Giới hạn: tối đa 1 tin tự động / 10 giây cho mỗi người nhận
         $rq=db()->prepare('SELECT 1 FROM messages WHERE from_uid=? AND to_uid=? AND auto_for IS NOT NULL AND created_at>(NOW() - INTERVAL 10 SECOND) LIMIT 1');$rq->execute([$uid,$to]);
         if($rq->fetchColumn())json_out(['ok'=>true,'skipped'=>true]);
       }
       try{
         $q=db()->prepare('INSERT INTO messages(from_uid,to_uid,content,caption,auto_for,created_at) VALUES(?,?,?,?,?,NOW())');$q->execute([$uid,$to,$text,$cap,$auto]);
       }catch(PDOException $e){
         if($auto!==null && (string)$e->getCode()==='23000')json_out(['ok'=>true,'skipped'=>true]);   // tin này đã được trả lời tự động rồi (tab / thiết bị khác)
         throw $e;
       }
     } elseif($c==='comments'){
       check_daily_limit('comments',(int)$uid,LIMIT_COMMENTS_PER_DAY,'bình luận');
       $parent=(int)($d['parent']??0);
       if($parent>0){
         // Trả lời một bình luận: luôn gắn vào bình luận gốc của chuỗi (1 cấp lồng nhau như Facebook), cùng bài viết với bình luận được trả lời
         $pq=db()->prepare('SELECT id,post_id,parent_id,uid FROM comments WHERE id=?');$pq->execute([$parent]);$pc=$pq->fetch();
         if(!$pc)json_out(['ok'=>false,'error'=>'Bình luận không còn tồn tại'],422);
         if(!can_see_post((int)$pc['post_id'],(int)$uid))json_out(['ok'=>false,'error'=>'Bạn không có quyền bình luận ở đây'],403);
         if(post_cm_off((int)$pc['post_id']))json_out(['ok'=>false,'error'=>'Bài viết này đã tắt bình luận'],403);
         $root=$pc['parent_id']!==null?(int)$pc['parent_id']:(int)$pc['id'];
         $q=db()->prepare('INSERT INTO comments(uid,post_id,parent_id,reply_to_uid,content,created_at) VALUES(?,?,?,?,?,NOW())');
         $q->execute([$uid,(int)$pc['post_id'],$root,(int)$pc['uid'],$text]);
         $newId=(int)db()->lastInsertId();
         save_mentions('comment',$newId,$rich['ments'],(int)$uid,post_group((int)$pc['post_id']));
       } else {
         if(empty($d['post']))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);
         if(!can_see_post((int)$d['post'],(int)$uid))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);
         if(post_cm_off((int)$d['post']))json_out(['ok'=>false,'error'=>'Bài viết này đã tắt bình luận'],403);
         $q=db()->prepare('INSERT INTO comments(uid,post_id,content,created_at) VALUES(?,?,?,NOW())');$q->execute([$uid,(int)$d['post'],$text]);
         $newId=(int)db()->lastInsertId();
         save_mentions('comment',$newId,$rich['ments'],(int)$uid,post_group((int)$d['post']));
       }
     } elseif($c==='posts'){
       check_daily_limit('posts',(int)$uid,LIMIT_POSTS_PER_DAY,'bài viết');
       // wall rỗng = bài công khai ở Bảng tin; có giá trị = đăng lên tường cá nhân của người đó
       $wall=null;$grp=null;$skind=null;$sref=null;
       if($isShare){
         // Chia sẻ nhóm công khai hoặc bài viết (ở Bảng tin, tường cá nhân, hoặc trong nhóm công khai), lên Bảng tin/tường mình hoặc vào một nhóm mình là thành viên
         $skind=(string)($d['share']['kind']??'');$sref=(int)($d['share']['ref']??0);
         if(!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
         if(!in_array($skind,['post','group'],true)||$sref<=0)json_out(['ok'=>false,'error'=>'Nội dung chia sẻ không hợp lệ'],422);
         $srcGroup=0;
         if($skind==='group'){
           $srcGroup=$sref;
           if(!public_group_visible($srcGroup,(int)$uid))json_out(['ok'=>false,'error'=>'Chỉ chia sẻ được nhóm công khai'],403);
         } else {
           $q=db()->prepare('SELECT group_id,share_kind FROM posts WHERE id=?');$q->execute([$sref]);$sp=$q->fetch();
           if(!$sp)json_out(['ok'=>false,'error'=>'Bài viết không còn tồn tại'],422);
           if($sp['share_kind']!==null)json_out(['ok'=>false,'error'=>'Không thể chia sẻ lại bài chia sẻ'],422);
           // Bài ở Bảng tin / tường cá nhân (group_id NULL) ai cũng xem được nên chia sẻ được; bài trong nhóm thì nhóm phải công khai
           $srcGroup=$sp['group_id']===null?0:(int)$sp['group_id'];
           if($srcGroup>0 && !public_group_visible($srcGroup,(int)$uid))json_out(['ok'=>false,'error'=>'Bài này nằm trong nhóm riêng tư nên không chia sẻ được'],403);
         }
         if(isset($d['group']) && $d['group']!==''){
           $grp=(int)$d['group'];
           if($grp<=0||group_role($grp,(int)$uid)===null)json_out(['ok'=>false,'error'=>'Bạn không phải thành viên của nhóm này'],403);
           if($grp===$srcGroup)json_out(['ok'=>false,'error'=>'Hãy chọn nơi khác để chia sẻ'],422);
         }
       } elseif(isset($d['group']) && $d['group']!==''){
         // Bài trong nhóm: chỉ thành viên mới được đăng
         $grp=(int)$d['group'];
         if($grp<=0||group_role($grp,(int)$uid)===null)json_out(['ok'=>false,'error'=>'Bạn không phải thành viên của nhóm này'],403);
       } elseif(isset($d['wall']) && $d['wall']!==''){
         $wall=(int)$d['wall'];
         if($wall<=0||!has_profile($wall))json_out(['ok'=>false,'error'=>'Tường không tồn tại'],422);
         // Chủ tường đã tắt "cho phép người khác viết lên tường": chỉ chính chủ được đăng
         if($wall!==(int)$uid && !wall_open($wall))json_out(['ok'=>false,'error'=>'Người này đã tắt tính năng viết lên tường'],403);
       }
       $q=db()->prepare('INSERT INTO posts(uid,wall_uid,group_id,share_kind,share_ref,content,created_at) VALUES(?,?,?,?,?,?,NOW())');$q->execute([$uid,$wall,$grp,$skind,$sref,$text]);
       $newId=(int)db()->lastInsertId();
       if($rich)save_mentions('post',$newId,$rich['ments'],(int)$uid,$grp);
     } elseif($c==='chat'){
       $q=db()->prepare('INSERT INTO chat(uid,content,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$text]);
     } else { json_out(['ok'=>false,'error'=>'Không thể thêm mục này'],422); }
     json_out(['ok'=>true,'id'=>(string)($newId??db()->lastInsertId())]);
   }
   if($action==='put'){
     $id=(string)($b['id']??'');
     if($c==='feedseen'){
       // Đánh dấu đã xem một loạt bài ở Bảng tin (data.ids = danh sách id bài, tối đa 50). Chỉ ghi bài mình xem được
       $ids=$d['ids']??[];if(!is_array($ids))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
       $q=db()->prepare('INSERT IGNORE INTO feed_seen(uid,post_id,seen_at) VALUES(?,?,NOW())');$n=0;
       foreach($ids as $x){ if($n>=50)break; $pid=(int)$x; if($pid<=0||!can_see_post($pid,(int)$uid))continue; $q->execute([$uid,$pid]);$n++; }
       json_out(['ok'=>true]);
     }
     if($c==='pviews'){
       // Lượt xem bài: MỖI lần xem được cộng dồn (cùng tài khoản xem nhiều lần vẫn tính, tự xem bài mình vẫn tính).
       // Chỉ chống spam: cùng một người + cùng một bài chỉ cộng tối đa 1 lần / VIEW_COOLDOWN giây. data.ids = id bài, tối đa 50
       $ids=$d['ids']??[];if(!is_array($ids))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
       $cd=8;$n=0;$done=[];
       $sel=db()->prepare('SELECT last_at FROM post_views WHERE uid=? AND post_id=? AND last_at>NOW()-INTERVAL '.$cd.' SECOND');
       $up=db()->prepare('INSERT INTO post_views(uid,post_id,last_at) VALUES(?,?,NOW()) ON DUPLICATE KEY UPDATE last_at=NOW()');
       $inc=db()->prepare('UPDATE posts SET views=views+1 WHERE id=?');
       foreach($ids as $x){ if($n>=50)break; $pid=(int)$x; if($pid<=0||isset($done[$pid])||!can_see_post($pid,(int)$uid))continue; $n++;$done[$pid]=1;
         $sel->execute([$uid,$pid]); if($sel->fetchColumn()!==false)continue;
         $up->execute([$uid,$pid]); $inc->execute([$pid]); }
       json_out(['ok'=>true]);
     }
     if($c==='profiles'){
       // Chỉ đổi công tắc "cho phép người khác viết lên tường" (Menu > Cài đặt)
       if(!array_key_exists('handle',$d) && !array_key_exists('bio',$d) && array_key_exists('wall_open',$d)){
         if(!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
         $q=db()->prepare('UPDATE profiles SET wall_open=? WHERE uid=?');$q->execute([!empty($d['wall_open'])?1:0,$uid]);
         json_out(['ok'=>true]);
       }
       // Chỉ đổi công tắc "trợ lý ảo tự trả lời tin nhắn đến" (Menu > Cài đặt)
       if(!array_key_exists('handle',$d) && !array_key_exists('bio',$d) && array_key_exists('auto_reply',$d)){
         if(!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
         $q=db()->prepare('UPDATE profiles SET auto_reply=? WHERE uid=?');$q->execute([!empty($d['auto_reply'])?1:0,$uid]);
         json_out(['ok'=>true]);
       }
       // Chỉ cập nhật tiểu sử (không gửi handle): không đụng tới tên/ảnh đại diện
       if(!array_key_exists('handle',$d) && array_key_exists('bio',$d)){
         if(!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
         $bio=normalize_bio((string)$d['bio']);
         if($bio===null||mb_strlen($bio,'UTF-8')>BIO_MAX)json_out(['ok'=>false,'error'=>'Tiểu sử tối đa '.BIO_MAX.' ký tự.'],422);
         $q=db()->prepare('UPDATE profiles SET bio=? WHERE uid=?');$q->execute([$bio,$uid]);
         json_out(['ok'=>true]);
       }
       $h=normalize_handle((string)($d['handle']??''));$a=(string)($d['avatar']??'❔');
       if(!valid_handle($h))json_out(['ok'=>false,'error'=>'Tên tài khoản phải có 2–17 ký tự: chữ cái (có dấu tiếng Việt), số, dấu cách, _ . - và không dùng emoji.'],422);
       // handle_key = chữ thường, so khớp từng dấu: "Hoa" = "hoa" nhưng "Hoa" ≠ "Hòa"
       $key=mb_strtolower($h,'UTF-8');
       // Tiểu sử: không gửi lên thì giữ nguyên bản cũ
       $bio=null;
       if(array_key_exists('bio',$d)){
         $bio=normalize_bio((string)$d['bio']);
         if($bio===null||mb_strlen($bio,'UTF-8')>BIO_MAX)json_out(['ok'=>false,'error'=>'Tiểu sử tối đa '.BIO_MAX.' ký tự.'],422);
       }
       $q=db()->prepare('SELECT uid FROM profiles WHERE handle_key=? AND uid<>?');$q->execute([$key,$uid]);
       if($q->fetch())json_out(['ok'=>false,'error'=>'Tên tài khoản đã được sử dụng'],409);
       // Không dùng ON DUPLICATE KEY UPDATE: nếu trùng handle_key (do tranh chấp) nó sẽ ghi đè hồ sơ của người khác
       try{
         if(has_profile((int)$uid)){
           if($bio===null){$q=db()->prepare('UPDATE profiles SET handle=?,handle_key=?,avatar=? WHERE uid=?');$q->execute([$h,$key,$a,$uid]);}
           else{$q=db()->prepare('UPDATE profiles SET handle=?,handle_key=?,avatar=?,bio=? WHERE uid=?');$q->execute([$h,$key,$a,$bio,$uid]);}
         } else {
           $q=db()->prepare('INSERT INTO profiles(uid,handle,handle_key,avatar,bio,created_at) VALUES(?,?,?,?,?,NOW())');$q->execute([$uid,$h,$key,$a,$bio??'']);
         }
       } catch(PDOException $e){if($e->getCode()==='23000') json_out(['ok'=>false,'error'=>'Tên tài khoản đã được sử dụng'],409);throw $e;}
       json_out(['ok'=>true]);
     }
     if($c==='posts'){
       // Sửa bài viết: chỉ tác giả. Bài chia sẻ được phép để trống lời
       $pid=(int)$id;
       $q=db()->prepare('SELECT uid,share_kind,content,group_id FROM posts WHERE id=?');$q->execute([$pid]);$prow=$q->fetch();
       if(!$prow)json_out(['ok'=>false,'error'=>'Bài viết không còn tồn tại'],422);
       if((int)$prow['uid']!==(int)$uid)json_out(['ok'=>false,'error'=>'Chỉ tác giả mới sửa được bài viết'],403);
       $text=(string)($d['text']??'');
       $rich=['ments'=>[]];
       if(!($prow['share_kind']!==null && $text==='')){
         $rich=rich_check($text,200,true);
         if(is_string($rich))json_out(['ok'=>false,'error'=>$rich],422);
       }
       if($text!==(string)$prow['content']){
         $q=db()->prepare('UPDATE posts SET content=?,edited_at=NOW() WHERE id=? AND uid=?');$q->execute([$text,$pid,$uid]);
         save_mentions('post',$pid,$rich['ments'],(int)$uid,$prow['group_id']!==null?(int)$prow['group_id']:null,true);
       }
       json_out(['ok'=>true]);
     }
     if($c==='ppins'){
       // Ghim bài viết (id = id bài). Mỗi tường / nhóm chỉ ghim 1 bài: ghim bài mới thì bài cũ tự bỏ ghim
       $pid=(int)$id;$sc=pin_scope($pid,(int)$uid);
       if($sc===null)json_out(['ok'=>false,'error'=>'Bài viết không còn tồn tại'],422);
       if($sc[0]==='deny')json_out(['ok'=>false,'error'=>'Bạn không có quyền ghim bài viết này'],403);
       $pdo=db();$pdo->beginTransaction();
       try{
         if($sc[0]==='group'){$q=$pdo->prepare('UPDATE posts SET pinned_at=NULL WHERE group_id=?');}
         else{$q=$pdo->prepare('UPDATE posts SET pinned_at=NULL WHERE group_id IS NULL AND COALESCE(wall_uid,uid)=?');}
         $q->execute([$sc[1]]);
         $q=$pdo->prepare('UPDATE posts SET pinned_at=NOW() WHERE id=?');$q->execute([$pid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true]);
     }
     if($c==='pcoff'){
       // Tắt bình luận của bài viết (id = id bài): tác giả, chủ tường hoặc quản trị viên nhóm. Bình luận cũ vẫn giữ nguyên
       $pid=(int)$id;$ok=$pid>0?cmoff_can($pid,(int)$uid):null;
       if($ok===null)json_out(['ok'=>false,'error'=>'Bài viết không còn tồn tại'],422);
       if(!$ok)json_out(['ok'=>false,'error'=>'Bạn không có quyền tắt bình luận bài viết này'],403);
       $q=db()->prepare('UPDATE posts SET comments_off=1 WHERE id=?');$q->execute([$pid]);
       json_out(['ok'=>true]);
     }
     if($c==='pmutes'){
       // Tắt thông báo về bài viết (id = id bài), chỉ ảnh hưởng riêng người này
       $pid=(int)$id;
       if($pid<=0||!can_see_post($pid,(int)$uid))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);
       $q=db()->prepare('INSERT IGNORE INTO post_mutes(uid,post_id,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$pid]);
       json_out(['ok'=>true]);
     }
     if($c==='psaves'){
       // Lưu bài viết (id = id bài), chỉ người này thấy. Lưu được cả bài trong nhóm công khai chưa tham gia
       $pid=(int)$id;
       if($pid<=0||!can_save_post($pid,(int)$uid))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);
       $q=db()->prepare('INSERT IGNORE INTO post_saves(uid,post_id,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$pid]);
       json_out(['ok'=>true]);
     }
     if($c==='creacts'){
       // Thích / không thích bình luận (id = id bình luận, data.kind = 'like' | 'dislike'). Mỗi người một lựa chọn cho mỗi bình luận; đổi lựa chọn thì ghi đè
       $cid=(int)$id;$kind=(string)($d['kind']??'');
       if($cid<=0||!in_array($kind,['like','dislike'],true))json_out(['ok'=>false,'error'=>'Dữ liệu không hợp lệ'],422);
       $q=db()->prepare('SELECT post_id FROM comments WHERE id=?');$q->execute([$cid]);$cpid=$q->fetchColumn();
       if($cpid===false||!can_see_post((int)$cpid,(int)$uid))json_out(['ok'=>false,'error'=>'Bình luận không hợp lệ'],422);
       $q=db()->prepare('INSERT INTO comment_reactions(comment_id,uid,kind,created_at) VALUES(?,?,?,NOW()) ON DUPLICATE KEY UPDATE kind=VALUES(kind)');$q->execute([$cid,$uid,$kind]);
       json_out(['ok'=>true]);
     }
     if($c==='likes'){$post=(string)($d['post']??'');if(!can_see_post((int)$post,(int)$uid))json_out(['ok'=>false,'error'=>'Bài viết không hợp lệ'],422);$q=db()->prepare('INSERT IGNORE INTO likes(id,post_id,uid,created_at) VALUES(?,?,?,NOW())');$q->execute([$id,$post,$uid]);json_out(['ok'=>true]);}
     if($c==='gjoin'){
       // Tham gia nhóm: nhóm công khai thì vào thẳng, nhóm riêng tư thì cần có lời mời. Người bị cấm không vào được
       $gid=(int)$id;
       if($gid<=0||!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Hãy tạo tài khoản trước'],422);
       $q=db()->prepare('SELECT privacy FROM user_groups WHERE id=?');$q->execute([$gid]);$pv=$q->fetchColumn();
       if($pv===false)json_out(['ok'=>false,'error'=>'Nhóm không tồn tại'],422);
       if(group_banned($gid,(int)$uid))json_out(['ok'=>false,'error'=>'Bạn không thể tham gia nhóm này'],403);
       if($pv!=='public'){
         $q=db()->prepare('SELECT 1 FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         if(!$q->fetch())json_out(['ok'=>false,'error'=>'Nhóm này riêng tư, bạn cần được mời'],403);
       }
       $pdo=db();$pdo->beginTransaction();
       try{
         $q=$pdo->prepare('INSERT IGNORE INTO group_members(group_id,uid,role,created_at) VALUES(?,?,\'member\',NOW())');$q->execute([$gid,$uid]);
         $q=$pdo->prepare('DELETE FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true]);
     }
     if($c==='groups'){
       // Đổi chế độ công khai / riêng tư (data.privacy) và/hoặc mô tả nhóm (data.description): quản trị viên của nhóm (id = id nhóm)
       $gid=(int)$id;
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới sửa được thông tin nhóm'],403);
       $hasPv=array_key_exists('privacy',$d);$hasDesc=array_key_exists('description',$d);
       if(!$hasPv && !$hasDesc)json_out(['ok'=>false,'error'=>'Không có gì để cập nhật'],422);
       $pv=null;$desc=null;
       if($hasPv){
         $pv=(string)$d['privacy'];
         if(!in_array($pv,['public','private'],true))json_out(['ok'=>false,'error'=>'Chế độ nhóm không hợp lệ'],422);
       }
       if($hasDesc){
         $desc=normalize_group_desc((string)$d['description']);
         if($desc===null)json_out(['ok'=>false,'error'=>'Mô tả nhóm tối đa '.GROUP_DESC_MAX.' ký tự.'],422);
       }
       if($pv!==null){$q=db()->prepare('UPDATE user_groups SET privacy=? WHERE id=?');$q->execute([$pv,$gid]);}
       if($desc!==null){$q=db()->prepare('UPDATE user_groups SET description=? WHERE id=?');$q->execute([$desc,$gid]);}
       json_out(['ok'=>true]);
     }
     if($c==='ginvites'){
       // Nhận lời mời: id = id nhóm. Phải còn lời mời và chưa bị cấm
       $gid=(int)$id;
       if($gid<=0)json_out(['ok'=>false,'error'=>'Nhóm không hợp lệ'],422);
       if(group_banned($gid,(int)$uid)){
         $q=db()->prepare('DELETE FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         json_out(['ok'=>false,'error'=>'Bạn không thể tham gia nhóm này'],403);
       }
       $q=db()->prepare('SELECT 1 FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
       if(!$q->fetch())json_out(['ok'=>false,'error'=>'Lời mời không còn hiệu lực'],422);
       $pdo=db();$pdo->beginTransaction();
       try{
         $q=$pdo->prepare('INSERT IGNORE INTO group_members(group_id,uid,role,created_at) VALUES(?,?,\'member\',NOW())');$q->execute([$gid,$uid]);
         $q=$pdo->prepare('DELETE FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true]);
     }
     if($c==='gadmininv'){
       // Chấp nhận lời mời làm quản trị viên: id = id nhóm. Phải còn lời mời và vẫn là thành viên thường của nhóm
       $gid=(int)$id;
       if($gid<=0)json_out(['ok'=>false,'error'=>'Nhóm không hợp lệ'],422);
       $q=db()->prepare('SELECT 1 FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
       if(!$q->fetch())json_out(['ok'=>false,'error'=>'Lời mời không còn hiệu lực'],422);
       if(group_role($gid,(int)$uid)===null){
         $q=db()->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         json_out(['ok'=>false,'error'=>'Bạn không còn ở trong nhóm này'],422);
       }
       $pdo=db();$pdo->beginTransaction();
       try{
         $q=$pdo->prepare('UPDATE group_members SET role=\'admin\' WHERE group_id=? AND uid=?');$q->execute([$gid,$uid]);
         $q=$pdo->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$uid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true]);
     }
     if($c==='gbans'){
       // Cấm thành viên (id = id nhóm, data.uid = người bị cấm). Quản trị viên không cấm được quản trị viên khác; chỉ người tạo nhóm mới cấm được họ
       $gid=(int)$id;$target=(int)($d['uid']??0);
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới cấm được thành viên'],403);
       if($target<=0||$target===(int)$uid||!has_profile($target))json_out(['ok'=>false,'error'=>'Không thể cấm tài khoản này'],422);
       $owner=group_owner($gid);
       if($target===$owner)json_out(['ok'=>false,'error'=>'Không thể cấm người tạo nhóm'],403);
       if(group_role($gid,$target)==='admin' && (int)$uid!==$owner)json_out(['ok'=>false,'error'=>'Chỉ người tạo nhóm mới cấm được quản trị viên'],403);
       $pdo=db();$pdo->beginTransaction();
       try{
         $q=$pdo->prepare('DELETE FROM group_members WHERE group_id=? AND uid=?');$q->execute([$gid,$target]);
         $q=$pdo->prepare('DELETE FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$target]);
         $q=$pdo->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$target]);
         $q=$pdo->prepare('INSERT IGNORE INTO group_bans(group_id,uid,banned_by,created_at) VALUES(?,?,?,NOW())');$q->execute([$gid,$target,$uid]);
         $pdo->commit();
       } catch(Throwable $e){ if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
       json_out(['ok'=>true]);
     }
     if($c==='gmembers'){
       // Đổi vai trò (id = id nhóm, data.uid, data.role). Quản trị viên nâng thành viên lên quản trị viên; chỉ người tạo nhóm mới gỡ quyền quản trị
       $gid=(int)$id;$target=(int)($d['uid']??0);$role=(string)($d['role']??'');
       if(!in_array($role,['admin','member'],true))json_out(['ok'=>false,'error'=>'Vai trò không hợp lệ'],422);
       // Không đặt thẳng quyền quản trị viên: phải mời (collection gadmininv) và người đó chấp nhận
       if($role==='admin')json_out(['ok'=>false,'error'=>'Hãy mời làm quản trị viên; họ chấp nhận thì mới trở thành quản trị viên'],403);
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới đổi được vai trò'],403);
       $owner=group_owner($gid);
       if(group_role($gid,$target)===null)json_out(['ok'=>false,'error'=>'Người này không ở trong nhóm'],422);
       if($role==='member'){
         if((int)$uid!==$owner)json_out(['ok'=>false,'error'=>'Chỉ người tạo nhóm mới gỡ được quyền quản trị viên'],403);
         if($target===$owner)json_out(['ok'=>false,'error'=>'Không thể gỡ quyền của người tạo nhóm'],422);
       }
       $q=db()->prepare('UPDATE group_members SET role=? WHERE group_id=? AND uid=?');$q->execute([$role,$gid,$target]);
       json_out(['ok'=>true]);
     }
     if($c==='follows'){
       // Theo dõi: id = uid người được theo dõi. Cần có hồ sơ cả hai phía, không tự theo dõi chính mình
       $to=(int)$id;
       if($to<=0||$to===(int)$uid||!has_profile($to)||!has_profile((int)$uid))json_out(['ok'=>false,'error'=>'Không thể theo dõi tài khoản này'],422);
       $q=db()->prepare('INSERT IGNORE INTO follows(follower_uid,followee_uid,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$to]);
       json_out(['ok'=>true]);
     }
     json_out(['ok'=>false,'error'=>'Không được phép cập nhật mục này'],403);
   }
   if($action==='expire'){
     // Chú thích đã hiện đủ 5 giây với người nhận: xóa hẳn, chỉ còn emoji
     if($c==='dm'){$q=db()->prepare('UPDATE messages SET caption=NULL WHERE id=? AND to_uid=?');$q->execute([(int)($b['id']??0),$uid]);json_out(['ok'=>true]);}
     json_out(['ok'=>false,'error'=>'Không hợp lệ'],422);
   }
   if($action==='read'){
     if($c==='notifs' && isset($d['id']) && $d['id']!==''){
       // Đánh dấu đã đọc MỘT thông báo (khi người dùng bấm vào nó); id = mã thông báo như 'l12', 'c5', 'f3'
       $k=(string)$d['id'];
       if(!preg_match('/^[a-z][0-9_]{1,38}$/',$k))json_out(['ok'=>false,'error'=>'Thông báo không hợp lệ'],422);
       $q=db()->prepare('INSERT IGNORE INTO notif_read(uid,notif_key,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$k]);
       json_out(['ok'=>true]);
     }
     if($c==='notifs'){
       // Đánh dấu đã xem toàn bộ thông báo tới thời điểm hiện tại
       $q=db()->prepare('INSERT INTO notif_seen(uid,seen_at) VALUES(?,NOW()) ON DUPLICATE KEY UPDATE seen_at=NOW()');$q->execute([$uid]);
       json_out(['ok'=>true]);
     }
     // Đánh dấu đã xem mọi tin mà người này gửi cho mình
     $peer=(int)($d['peer']??0);
     $q=db()->prepare('UPDATE messages SET read_at=NOW() WHERE to_uid=? AND from_uid=? AND read_at IS NULL');$q->execute([$uid,$peer]);
     json_out(['ok'=>true]);
   }
   if($action==='delete'){
     $id=(string)($b['id']??'');
     if($c==='ppins'){
       // Bỏ ghim (id = id bài)
       $pid=(int)$id;$sc=pin_scope($pid,(int)$uid);
       if($sc===null)json_out(['ok'=>true]);
       if($sc[0]==='deny')json_out(['ok'=>false,'error'=>'Bạn không có quyền bỏ ghim bài viết này'],403);
       $q=db()->prepare('UPDATE posts SET pinned_at=NULL WHERE id=?');$q->execute([$pid]);
       json_out(['ok'=>true]);
     }
     if($c==='pcoff'){
       // Bật lại bình luận (id = id bài)
       $pid=(int)$id;$ok=$pid>0?cmoff_can($pid,(int)$uid):null;
       if($ok===null)json_out(['ok'=>true]);
       if(!$ok)json_out(['ok'=>false,'error'=>'Bạn không có quyền bật bình luận bài viết này'],403);
       $q=db()->prepare('UPDATE posts SET comments_off=0 WHERE id=?');$q->execute([$pid]);
       json_out(['ok'=>true]);
     }
     if($c==='notifs'){
       // Xóa (ẩn) một thông báo của riêng người dùng này; id = mã thông báo như 'l12', 'c5', 'f3', 'i7', 'm4_2', 'n9_2'
       if(!preg_match('/^[a-z][0-9_]{1,38}$/',$id))json_out(['ok'=>false,'error'=>'Thông báo không hợp lệ'],422);
       $q=db()->prepare('INSERT IGNORE INTO notif_hidden(uid,notif_key,created_at) VALUES(?,?,NOW())');$q->execute([$uid,$id]);
       json_out(['ok'=>true]);
     }
     if($c==='pmutes'){$q=db()->prepare('DELETE FROM post_mutes WHERE uid=? AND post_id=?');$q->execute([$uid,(int)$id]);json_out(['ok'=>true]);}
     if($c==='psaves'){$q=db()->prepare('DELETE FROM post_saves WHERE uid=? AND post_id=?');$q->execute([$uid,(int)$id]);json_out(['ok'=>true]);}
     if($c==='creacts'){$q=db()->prepare('DELETE FROM comment_reactions WHERE comment_id=? AND uid=?');$q->execute([(int)$id,$uid]);json_out(['ok'=>true]);}
     if($c==='likes'){$q=db()->prepare('DELETE FROM likes WHERE id=? AND uid=?');$q->execute([$id,$uid]);json_out(['ok'=>true]);}
     if($c==='follows'){$q=db()->prepare('DELETE FROM follows WHERE follower_uid=? AND followee_uid=?');$q->execute([$uid,(int)$id]);json_out(['ok'=>true]);}
     if($c==='ginvites'){$q=db()->prepare('DELETE FROM group_invites WHERE group_id=? AND to_uid=?');$q->execute([(int)$id,$uid]);json_out(['ok'=>true]);}
     if($c==='gadmininv'){
       // Từ chối lời mời của chính mình, hoặc (có data.uid) quản trị viên thu hồi lời mời đã gửi
       $gid=(int)$id;$target=(int)$uid;
       if(isset($d['uid']) && $d['uid']!=='' && (int)$d['uid']!==(int)$uid){
         if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới thu hồi được lời mời'],403);
         $target=(int)$d['uid'];
       }
       $q=db()->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$target]);
       json_out(['ok'=>true]);
     }
     if($c==='gmembers'){
       // id = id nhóm. Không gửi data.uid = tự rời nhóm; có data.uid = quản trị viên xóa thành viên khỏi nhóm (họ vẫn có thể được mời lại)
       $gid=(int)$id;
       $target=(isset($d['uid']) && $d['uid']!=='')?(int)$d['uid']:(int)$uid;
       if(group_role($gid,(int)$uid)===null)json_out(['ok'=>false,'error'=>'Bạn không ở trong nhóm này'],403);
       if($target===(int)$uid){leave_group($gid,(int)$uid);json_out(['ok'=>true]);}
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới xóa được thành viên'],403);
       $owner=group_owner($gid);
       if($target===$owner)json_out(['ok'=>false,'error'=>'Không thể xóa người tạo nhóm'],403);
       $trole=group_role($gid,$target);
       if($trole===null)json_out(['ok'=>true]);
       if($trole==='admin' && (int)$uid!==$owner)json_out(['ok'=>false,'error'=>'Chỉ người tạo nhóm mới xóa được quản trị viên'],403);
       $q=db()->prepare('DELETE FROM group_members WHERE group_id=? AND uid=?');$q->execute([$gid,$target]);
       $q=db()->prepare('DELETE FROM group_admin_invites WHERE group_id=? AND to_uid=?');$q->execute([$gid,$target]);
       json_out(['ok'=>true]);
     }
     if($c==='gbans'){
       // Bỏ cấm (id = id nhóm, data.uid)
       $gid=(int)$id;
       if(group_role($gid,(int)$uid)!=='admin')json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới bỏ cấm được'],403);
       $q=db()->prepare('DELETE FROM group_bans WHERE group_id=? AND uid=?');$q->execute([$gid,(int)($d['uid']??0)]);
       json_out(['ok'=>true]);
     }
     if($c==='groups'){
       // Xóa nhóm: quản trị viên của nhóm hoặc chủ trang (bài viết, bình luận, thành viên của nhóm bị xóa theo)
       $gid=(int)$id;
       if(group_role($gid,(int)$uid)!=='admin' && !$user['is_owner'])json_out(['ok'=>false,'error'=>'Chỉ quản trị viên mới xóa được nhóm'],403);
       $q=db()->prepare('DELETE FROM user_groups WHERE id=?');$q->execute([$gid]);
       json_out(['ok'=>true]);
     }
     // Xóa được: tác giả, chủ tường, quản trị viên nhóm (với bài trong nhóm), hoặc admin
     if($c==='posts'){$q=db()->prepare('DELETE FROM posts WHERE id=? AND (uid=? OR wall_uid=? OR ? OR (group_id IS NOT NULL AND group_id IN (SELECT group_id FROM group_members WHERE uid=? AND role=\'admin\')))');$q->execute([$id,$uid,$uid,(int)$user['is_owner'],$uid]);json_out(['ok'=>true]);}
     json_out(['ok'=>false,'error'=>'Không được phép xóa mục này'],403);
   }
 }
 if($action==='snapshot'){
   $data=[];
   $ui=(int)$user['id']; // số nguyên lấy từ phiên đăng nhập nên nhúng thẳng vào SQL được
   $mine="SELECT group_id FROM group_members WHERE uid=$ui"; // các nhóm mình đang tham gia
   $muted="SELECT post_id FROM post_mutes WHERE uid=$ui"; // các bài mình đã tắt thông báo
   // Nhóm mình xem được nội dung: nhóm mình tham gia + nhóm công khai mà mình không bị cấm
   $vis="SELECT group_id FROM group_members WHERE uid=$ui UNION SELECT id FROM user_groups WHERE privacy='public' AND id NOT IN (SELECT group_id FROM group_bans WHERE uid=$ui)";
   // Tự loại khỏi Đã lưu các bài không còn xem được (nhóm chuyển riêng tư / mình rời nhóm / bị cấm). Bài bị xóa thì khóa ngoại đã xóa bản lưu
   db()->exec("DELETE FROM post_saves WHERE uid=$ui AND post_id IN (SELECT id FROM posts WHERE group_id IS NOT NULL AND group_id NOT IN ($vis))");
   $queries=[
     'profiles'=>'SELECT uid AS id,uid,handle,avatar,bio,wall_open,IF(uid='.$ui.',auto_reply,0) AS auto_reply,(SELECT COALESCE(SUM(p.views),0) FROM posts p WHERE p.uid=profiles.uid AND p.group_id IS NULL) AS views,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM profiles ORDER BY created_at DESC LIMIT 500',
     // Bài trong nhóm (kèm bình luận, lượt thích) chỉ trả cho thành viên của nhóm đó
     'posts'=>"SELECT id,uid,wall_uid AS wall,group_id AS grp,share_kind AS skind,share_ref AS sref,content AS text,COALESCE(UNIX_TIMESTAMP(pinned_at),0)*1000 AS pin,(edited_at IS NOT NULL) AS edited,comments_off AS cmoff,(SELECT COUNT(*) FROM posts sh WHERE sh.share_kind='post' AND sh.share_ref=posts.id) AS shares,views,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM posts WHERE (group_id IS NULL OR group_id IN ($vis)) AND (id IN (SELECT id FROM (SELECT id FROM posts WHERE group_id IS NULL OR group_id IN ($vis) ORDER BY created_at DESC LIMIT 500) top500) OR id IN (SELECT post_id FROM post_saves WHERE uid=$ui)) ORDER BY created_at DESC",
     'comments'=>"SELECT c.id,c.post_id AS post,c.parent_id AS parent,c.reply_to_uid AS replyto,c.uid,c.content AS text,UNIX_TIMESTAMP(c.created_at)*1000 AS ts FROM comments c JOIN posts p ON p.id=c.post_id WHERE p.group_id IS NULL OR p.group_id IN ($vis) ORDER BY c.created_at ASC LIMIT 1000",
     // Thích / không thích bình luận. Người thích hiện danh tính; người không thích ẩn danh (uid để trống, trừ chính mình)
     'creacts'=>"SELECT CONCAT(r.comment_id,'_',IF(r.kind='like' OR r.uid=$ui,r.uid,'x')) AS id,r.comment_id AS comment,IF(r.kind='like' OR r.uid=$ui,r.uid,'') AS uid,r.kind,UNIX_TIMESTAMP(r.created_at)*1000 AS ts FROM comment_reactions r JOIN comments c ON c.id=r.comment_id JOIN posts p ON p.id=c.post_id WHERE p.group_id IS NULL OR p.group_id IN ($vis) LIMIT 20000",
     'likes'=>"SELECT l.id,l.post_id AS post,l.uid,UNIX_TIMESTAMP(l.created_at)*1000 AS ts FROM likes l JOIN posts p ON p.id=l.post_id WHERE p.group_id IS NULL OR p.group_id IN ($vis) LIMIT 2000",
     'chat'=>'SELECT id,uid,content AS text,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM chat ORDER BY created_at DESC LIMIT 80',
     'follows'=>'SELECT CONCAT(follower_uid,\'_\',followee_uid) AS id,follower_uid AS uid,followee_uid AS `to`,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM follows LIMIT 20000',
     // Nhóm: chỉ nhóm mình là thành viên; thành viên của các nhóm đó; danh sách bị cấm (chỉ quản trị viên thấy); lời mời gửi tới mình và lời mời đang chờ trong nhóm mình
     'groups'=>"SELECT g.id,g.name,g.privacy,g.description AS descr,g.owner_uid AS owner,g.creator_uid AS creator,(SELECT COUNT(*) FROM group_members x WHERE x.group_id=g.id) AS members,UNIX_TIMESTAMP(g.created_at)*1000 AS ts FROM user_groups g JOIN group_members m ON m.group_id=g.id AND m.uid=$ui ORDER BY m.created_at DESC",
     'pgroups'=>"SELECT g.id,g.name,g.privacy,g.description AS descr,g.owner_uid AS owner,g.creator_uid AS creator,(SELECT COUNT(*) FROM group_members x WHERE x.group_id=g.id) AS members,UNIX_TIMESTAMP(g.created_at)*1000 AS ts FROM user_groups g WHERE g.privacy='public' AND g.id NOT IN (SELECT group_id FROM group_bans WHERE uid=$ui) ORDER BY members DESC, g.created_at DESC LIMIT 500",
     'gmembers'=>"SELECT CONCAT(gm.group_id,'_',gm.uid) AS id,gm.group_id AS grp,gm.uid,gm.role,UNIX_TIMESTAMP(gm.created_at)*1000 AS ts FROM group_members gm WHERE gm.group_id IN ($mine) ORDER BY gm.created_at ASC LIMIT 5000",
     'gbans'=>"SELECT CONCAT(b.group_id,'_',b.uid) AS id,b.group_id AS grp,b.uid,UNIX_TIMESTAMP(b.created_at)*1000 AS ts FROM group_bans b WHERE b.group_id IN (SELECT group_id FROM group_members WHERE uid=$ui AND role='admin') LIMIT 2000",
     'ginvites'=>"SELECT i.id,i.group_id AS grp,g.name,i.from_uid AS uid,i.to_uid AS rcpt,UNIX_TIMESTAMP(i.created_at)*1000 AS ts FROM group_invites i JOIN user_groups g ON g.id=i.group_id WHERE i.to_uid=$ui OR i.group_id IN ($mine) LIMIT 2000",
     // Bài viết mình đã tắt thông báo
     'pmutes'=>"SELECT post_id AS id,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM post_mutes WHERE uid=$ui",
     // Bài viết mình đã lưu (mới lưu trước)
     'psaves'=>"SELECT post_id AS id,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM post_saves WHERE uid=$ui ORDER BY created_at DESC LIMIT 2000",
     // Bài mình đã xem ở Bảng tin (2000 bài gần nhất)
     'feedseen'=>"SELECT post_id AS id,UNIX_TIMESTAMP(seen_at)*1000 AS ts FROM feed_seen WHERE uid=$ui ORDER BY seen_at DESC LIMIT 2000",
   ];
   // Lời mời làm quản trị viên: gửi tới mình, và (nếu mình là quản trị viên) các lời mời đang chờ trong nhóm mình quản lý
   $queries['gadmininv']="SELECT CONCAT(i.group_id,'_',i.to_uid) AS id,i.group_id AS grp,g.name,i.from_uid AS uid,i.to_uid AS rcpt,UNIX_TIMESTAMP(i.created_at)*1000 AS ts FROM group_admin_invites i JOIN user_groups g ON g.id=i.group_id JOIN group_members gm ON gm.group_id=i.group_id AND gm.uid=i.to_uid WHERE i.to_uid=$ui OR i.group_id IN (SELECT group_id FROM group_members WHERE uid=$ui AND role='admin') LIMIT 2000";
   foreach($queries as $k=>$sql){$data[$k]=db()->query($sql)->fetchAll();}
   // Chỉ trả tin nhắn riêng mà chính người dùng này gửi hoặc nhận
   $q=db()->prepare('SELECT id,from_uid AS uid,to_uid AS rcpt,content AS text,IF(to_uid=?,caption,NULL) AS cap,(from_uid=? AND caption IS NOT NULL) AS hascap,(auto_for IS NOT NULL) AS auto,(read_at IS NOT NULL) AS seen,UNIX_TIMESTAMP(created_at)*1000 AS ts FROM messages WHERE from_uid=? OR to_uid=? ORDER BY created_at DESC,id DESC LIMIT 800');
   $q->execute([$uid,$uid,$uid,$uid]); $data['dm']=$q->fetchAll();
   // Thông báo: người khác thích / bình luận bài của mình, hoặc theo dõi mình (không tính hành động của chính mình)
   $q=db()->prepare("SELECT n.*,((n.id COLLATE utf8mb4_unicode_ci) IN (SELECT notif_key FROM notif_read WHERE uid=$ui)) AS rd FROM (
     SELECT CONCAT('l',l.id) AS id,'like' AS kind,l.uid AS uid,l.post_id AS post,'' AS text,UNIX_TIMESTAMP(l.created_at)*1000 AS ts FROM likes l JOIN posts p ON p.id=l.post_id WHERE p.uid=? AND l.uid<>? AND (p.group_id IS NULL OR p.group_id IN ($mine)) AND p.id NOT IN ($muted)
     UNION ALL
     SELECT CONCAT('c',c.id),IF(c.reply_to_uid=?,'reply','comment'),c.uid,c.post_id,c.content,UNIX_TIMESTAMP(c.created_at)*1000 FROM comments c JOIN posts p ON p.id=c.post_id WHERE (p.uid=? OR c.reply_to_uid=?) AND c.uid<>? AND (p.group_id IS NULL OR p.group_id IN ($mine)) AND p.id NOT IN ($muted)
     UNION ALL
     SELECT CONCAT('f',f.follower_uid),'follow',f.follower_uid,NULL,'',UNIX_TIMESTAMP(f.created_at)*1000 FROM follows f WHERE f.followee_uid=?
     UNION ALL
     SELECT CONCAT('i',i.id),'ginvite',i.from_uid,i.group_id,g.name,UNIX_TIMESTAMP(i.created_at)*1000 FROM group_invites i JOIN user_groups g ON g.id=i.group_id WHERE i.to_uid=?
     UNION ALL
     SELECT CONCAT('a',i.group_id,'_',i.to_uid),'gadmininv',i.from_uid,i.group_id,g.name,UNIX_TIMESTAMP(i.created_at)*1000 FROM group_admin_invites i JOIN user_groups g ON g.id=i.group_id WHERE i.to_uid=?
     UNION ALL
     SELECT CONCAT('m',pm.post_id,'_',pm.uid),'mention',pm.from_uid,pm.post_id,p.content,UNIX_TIMESTAMP(pm.created_at)*1000 FROM post_mentions pm JOIN posts p ON p.id=pm.post_id WHERE pm.uid=? AND (p.group_id IS NULL OR p.group_id IN ($mine))
     UNION ALL
     SELECT CONCAT('n',cm.comment_id,'_',cm.uid),'cmention',cm.from_uid,c.post_id,c.content,UNIX_TIMESTAMP(cm.created_at)*1000 FROM comment_mentions cm JOIN comments c ON c.id=cm.comment_id JOIN posts p ON p.id=c.post_id WHERE cm.uid=? AND (p.group_id IS NULL OR p.group_id IN ($mine)) AND NOT ((p.uid=? OR COALESCE(c.reply_to_uid,0)=?) AND p.id NOT IN ($muted))
   ) n WHERE (n.id COLLATE utf8mb4_unicode_ci) NOT IN (SELECT notif_key FROM notif_hidden WHERE uid=?) ORDER BY ts DESC LIMIT 100");
   // Hai thông báo cuối: nếu người được nhắc đồng thời là chủ bài / người được trả lời (và chưa tắt thông báo) thì đã có thông báo bình luận / trả lời, không báo trùng
   $q->execute([$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid,$uid]); $data['notifs']=$q->fetchAll();
   $q=db()->prepare("SELECT 'me' AS id,UNIX_TIMESTAMP(seen_at)*1000 AS ts FROM notif_seen WHERE uid=?");
   $q->execute([$uid]); $data['notifmeta']=$q->fetchAll();
   foreach($data as &$rows){foreach($rows as &$r){
     foreach(['id','uid','rcpt','wall','post','to','parent','replyto','grp','owner','creator','sref','comment'] as $f){ if(array_key_exists($f,$r)) $r[$f]=$r[$f]===null?'':(string)$r[$f]; }
     $r['ts']=(int)$r['ts'];
     if(array_key_exists('seen',$r)) $r['seen']=(int)$r['seen'];
     if(array_key_exists('rd',$r)) $r['rd']=(int)$r['rd'];
     if(array_key_exists('members',$r)) $r['members']=(int)$r['members'];
     if(array_key_exists('hascap',$r)) $r['hascap']=(int)$r['hascap'];
     if(array_key_exists('pin',$r)) $r['pin']=(int)$r['pin'];
     if(array_key_exists('shares',$r)) $r['shares']=(int)$r['shares'];
     if(array_key_exists('views',$r)) $r['views']=(int)$r['views'];
     if(array_key_exists('edited',$r)) $r['edited']=(int)$r['edited'];
     if(array_key_exists('cmoff',$r)) $r['cmoff']=(int)$r['cmoff'];
     if(array_key_exists('skind',$r)) $r['skind']=(string)($r['skind']??'');
     if(array_key_exists('descr',$r)) $r['descr']=(string)($r['descr']??'');
     if(array_key_exists('cap',$r)) $r['cap']=(string)($r['cap']??'');
   } unset($r);} unset($rows);
   json_out(['ok'=>true,'data'=>$data]);
 }
 json_out(['ok'=>false,'error'=>'Không tìm thấy yêu cầu'],404);
} catch(Throwable $e){error_log((string)$e);json_out(['ok'=>false,'error'=>'Lỗi máy chủ. Kiểm tra cấu hình và nhật ký PHP.'],500);}
