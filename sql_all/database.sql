-- =====================================================================
-- database.sql — Cấu trúc CSDL đầy đủ (chạy MỘT LẦN trên CSDL trống)
-- MySQL 8 / MariaDB, InnoDB, utf8mb4. Đã gộp mọi cột, chỉ mục, khóa ngoại
-- từ các migration cũ nên KHÔNG cần chạy file migration_*.sql hay ALTER nào nữa.
-- Có thể chạy lại an toàn: dùng CREATE TABLE IF NOT EXISTS (không xóa dữ liệu cũ).
-- =====================================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

-- ---------------------------------------------------------------------
-- 1. TÀI KHOẢN & HỒ SƠ
-- ---------------------------------------------------------------------

-- Giới hạn theo ngày (LIMIT_POSTS_PER_DAY, LIMIT_COMMENTS_PER_DAY, LIMIT_REGISTER_PER_DAY ở index.php)
-- đếm theo created_at nên cần idx_users_created, idx_posts_uid_time, idx_comments_uid_time
CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(24) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  is_owner TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL,
  INDEX idx_users_created(created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- handle: tên hiển thị (2–17 ký tự chữ/số, hỗ trợ tiếng Việt, không emoji; avatar là emoji)
-- handle_key: handle viết thường, so khớp theo từng dấu (utf8mb4_bin) => "Hoa" trùng "hoa" nhưng khác "Hòa"
-- bio: tiểu sử (tối đa 255 ký tự, có dấu và emoji)
-- wall_open: 1 = cho người khác viết lên tường mình; 0 = chỉ mình được đăng
-- auto_reply: 1 = trợ lý ảo (trưởng nhóm) tự trả lời tin nhắn riêng đến (chỉ chạy khi người nhận đang mở trang)
CREATE TABLE IF NOT EXISTS profiles (
  uid BIGINT UNSIGNED PRIMARY KEY,
  handle VARCHAR(80) NOT NULL,
  handle_key VARCHAR(80) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  avatar VARCHAR(32) NOT NULL,
  bio VARCHAR(255) NOT NULL DEFAULT '',
  wall_open TINYINT(1) NOT NULL DEFAULT 1,
  auto_reply TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_profiles_handle_key(handle_key),
  CONSTRAINT fk_profiles_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Ghi nhớ đăng nhập: cookie remember_me = selector:validator; chỉ lưu SHA-256 của validator. Hết hạn sau REMEMBER_DAYS ngày (index.php, hiện 90)
CREATE TABLE IF NOT EXISTS remember_tokens (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  selector CHAR(24) NOT NULL,
  validator_hash CHAR(64) NOT NULL,
  expires_at DATETIME NOT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_selector(selector),
  KEY idx_user(user_id),
  KEY idx_expires(expires_at),
  CONSTRAINT fk_rt_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Theo dõi: follower_uid theo dõi followee_uid
CREATE TABLE IF NOT EXISTS follows (
  follower_uid BIGINT UNSIGNED NOT NULL,
  followee_uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(follower_uid,followee_uid),
  INDEX idx_follows_followee(followee_uid),
  CONSTRAINT fk_follows_follower FOREIGN KEY(follower_uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_follows_followee FOREIGN KEY(followee_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 2. NHÓM (phải tạo trước posts vì posts.group_id tham chiếu user_groups)
-- ---------------------------------------------------------------------

-- Tên nhóm: 2–50 ký tự (chữ Latin có dấu, số, dấu cách, - và _). Đặt tên user_groups vì GROUPS là từ khóa MySQL 8
-- owner_uid = người đứng đầu hiện tại (đổi chủ khi người đó rời nhóm)
-- creator_uid = người tạo nhóm, không đổi: dùng để giới hạn mỗi người tạo tối đa 10 nhóm
-- privacy: 'public' = tìm kiếm được, ai cũng xem/tham gia; 'private' = ẩn, chỉ vào khi được mời
-- description: mô tả nhóm, tối đa 500 ký tự (có dấu và emoji)
CREATE TABLE IF NOT EXISTS user_groups (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(50) NOT NULL,
  owner_uid BIGINT UNSIGNED NOT NULL,
  creator_uid BIGINT UNSIGNED NOT NULL,
  privacy ENUM('public','private') NOT NULL DEFAULT 'public',
  description VARCHAR(500) NOT NULL DEFAULT '',
  created_at DATETIME NOT NULL,
  INDEX idx_groups_privacy(privacy,created_at),
  INDEX idx_groups_creator(creator_uid),
  CONSTRAINT fk_groups_owner FOREIGN KEY(owner_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Thành viên nhóm. role: 'admin' = quản trị viên, 'member' = thành viên
CREATE TABLE IF NOT EXISTS group_members (
  group_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  role ENUM('admin','member') NOT NULL DEFAULT 'member',
  created_at DATETIME NOT NULL,
  PRIMARY KEY(group_id,uid),
  INDEX idx_gm_uid(uid),
  CONSTRAINT fk_gm_group FOREIGN KEY(group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_gm_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Người bị cấm khỏi nhóm: không thể được mời hay tham gia lại cho đến khi quản trị viên bỏ cấm
CREATE TABLE IF NOT EXISTS group_bans (
  group_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  banned_by BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(group_id,uid),
  CONSTRAINT fk_gb_group FOREIGN KEY(group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_gb_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_gb_by FOREIGN KEY(banned_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Lời mời vào nhóm (mọi thành viên đều mời được). Tham gia => thành viên; Từ chối => xóa lời mời
CREATE TABLE IF NOT EXISTS group_invites (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  group_id BIGINT UNSIGNED NOT NULL,
  from_uid BIGINT UNSIGNED NOT NULL,
  to_uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_invite(group_id,to_uid),
  INDEX idx_gi_to(to_uid),
  CONSTRAINT fk_gi_group FOREIGN KEY(group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_gi_from FOREIGN KEY(from_uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_gi_to FOREIGN KEY(to_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Lời mời làm quản trị viên: chỉ khi người đó Chấp nhận thì group_members.role mới thành 'admin'.
-- Từ chối / bị xóa / bị cấm / rời nhóm thì lời mời bị xóa
CREATE TABLE IF NOT EXISTS group_admin_invites (
  group_id BIGINT UNSIGNED NOT NULL,
  to_uid BIGINT UNSIGNED NOT NULL,
  from_uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(group_id,to_uid),
  INDEX idx_gai_to(to_uid),
  CONSTRAINT fk_gai_group FOREIGN KEY(group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_gai_to FOREIGN KEY(to_uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_gai_from FOREIGN KEY(from_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 3. BÀI VIẾT, BÌNH LUẬN, TƯƠNG TÁC
-- ---------------------------------------------------------------------

-- wall_uid: NULL = bài công khai ở Bảng tin; có giá trị = bài trên tường cá nhân của người đó
-- group_id: NULL = không thuộc nhóm; có giá trị = bài trong nhóm (xóa nhóm thì xóa bài, bình luận, lượt thích)
-- share_kind/share_ref: bài chia sẻ. 'group' => nhóm công khai id = share_ref; 'post' => bài viết id = share_ref.
--   Không đặt khóa ngoại: bài/nhóm gốc bị xóa hoặc thành riêng tư thì bài chia sẻ vẫn còn (giao diện hiện "không còn"). content có thể rỗng
-- pinned_at: thời điểm ghim (NULL = không ghim); mỗi tường / mỗi nhóm chỉ ghim 1 bài
-- edited_at: thời điểm sửa gần nhất (NULL = chưa sửa)
-- views: tổng lượt xem CỘNG DỒN (mỗi lần xem +1, kể cả tự xem)
-- comments_off: 1 = đã tắt bình luận (bình luận cũ vẫn giữ)
CREATE TABLE IF NOT EXISTS posts (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid BIGINT UNSIGNED NOT NULL,
  wall_uid BIGINT UNSIGNED NULL,
  group_id BIGINT UNSIGNED NULL,
  share_kind ENUM('post','group') NULL,
  share_ref BIGINT UNSIGNED NULL,
  content VARCHAR(1000) NOT NULL,
  created_at DATETIME NOT NULL,
  pinned_at DATETIME NULL,
  edited_at DATETIME NULL,
  views BIGINT UNSIGNED NOT NULL DEFAULT 0,
  comments_off TINYINT(1) NOT NULL DEFAULT 0,
  INDEX(created_at),
  INDEX idx_posts_wall(wall_uid,created_at),
  INDEX idx_posts_group(group_id,created_at),
  INDEX idx_posts_share(share_kind,share_ref),
  INDEX idx_posts_uid_time(uid,created_at),
  CONSTRAINT fk_posts_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_posts_wall FOREIGN KEY(wall_uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_posts_group FOREIGN KEY(group_id) REFERENCES user_groups(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Tắt thông báo về một bài viết (thích / bình luận / trả lời) đối với riêng người dùng này
CREATE TABLE IF NOT EXISTS post_mutes (
  uid BIGINT UNSIGNED NOT NULL,
  post_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(uid,post_id),
  INDEX idx_pm_post(post_id),
  CONSTRAINT fk_pm_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_pm_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Thời điểm xem gần nhất của từng (người, bài) để chống spam (tối đa 1 lượt / 5 giây)
CREATE TABLE IF NOT EXISTS post_views (
  uid BIGINT UNSIGNED NOT NULL,
  post_id BIGINT UNSIGNED NOT NULL,
  last_at DATETIME NOT NULL,
  PRIMARY KEY(uid,post_id),
  INDEX idx_pv_post(post_id),
  CONSTRAINT fk_pv_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_pv_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Bài đã xem ở Bảng tin (hạ điểm bài đã xem trong thuật toán buildFeed). Đồng bộ giữa các thiết bị
CREATE TABLE IF NOT EXISTS feed_seen (
  uid BIGINT UNSIGNED NOT NULL,
  post_id BIGINT UNSIGNED NOT NULL,
  seen_at DATETIME NOT NULL,
  PRIMARY KEY(uid,post_id),
  INDEX idx_fs_uid_time(uid,seen_at),
  CONSTRAINT fk_fs_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_fs_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Bài viết đã lưu (Menu > Đã lưu). Chỉ người lưu thấy
CREATE TABLE IF NOT EXISTS post_saves (
  uid BIGINT UNSIGNED NOT NULL,
  post_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(uid,post_id),
  INDEX idx_ps_post(post_id),
  INDEX idx_ps_uid_time(uid,created_at),
  CONSTRAINT fk_ps_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_ps_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS comments (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid BIGINT UNSIGNED NOT NULL,
  post_id BIGINT UNSIGNED NOT NULL,
  parent_id BIGINT UNSIGNED NULL,
  reply_to_uid BIGINT UNSIGNED NULL,
  content VARCHAR(500) NOT NULL,
  created_at DATETIME NOT NULL,
  INDEX(post_id,created_at),
  INDEX idx_comments_parent(parent_id),
  INDEX idx_comments_uid_time(uid,created_at),
  CONSTRAINT fk_comments_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_comments_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
  CONSTRAINT fk_comments_parent FOREIGN KEY(parent_id) REFERENCES comments(id) ON DELETE CASCADE,
  CONSTRAINT fk_comments_reply_to FOREIGN KEY(reply_to_uid) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Nhắc đến (@tên): uid = người được nhắc, from_uid = người viết. Dùng để tạo thông báo.
-- Hashtag không có bảng riêng: #thẻ nằm trong nội dung bài (tối đa 30 ký tự/thẻ, 3 thẻ khác nhau/bài)
CREATE TABLE IF NOT EXISTS post_mentions (
  post_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  from_uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(post_id,uid),
  INDEX idx_pmen_uid(uid,created_at),
  CONSTRAINT fk_pmen_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
  CONSTRAINT fk_pmen_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_pmen_from FOREIGN KEY(from_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS comment_mentions (
  comment_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  from_uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(comment_id,uid),
  INDEX idx_cmen_uid(uid,created_at),
  CONSTRAINT fk_cmen_comment FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
  CONSTRAINT fk_cmen_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_cmen_from FOREIGN KEY(from_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Thích / không thích bình luận. Mỗi người một lựa chọn cho mỗi bình luận.
-- Người thích hiện danh tính; người không thích được ẩn danh (máy chủ không gửi uid người khác về giao diện)
CREATE TABLE IF NOT EXISTS comment_reactions (
  comment_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  kind ENUM('like','dislike') NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(comment_id,uid),
  INDEX idx_cr_kind(comment_id,kind),
  CONSTRAINT fk_cr_comment FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
  CONSTRAINT fk_cr_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS likes (
  id VARCHAR(80) PRIMARY KEY,
  post_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_like(post_id,uid),
  CONSTRAINT fk_likes_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_likes_post FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 4. TRÒ CHUYỆN & TIN NHẮN
-- ---------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS chat (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid BIGINT UNSIGNED NOT NULL,
  content VARCHAR(500) NOT NULL,
  created_at DATETIME NOT NULL,
  INDEX(created_at),
  CONSTRAINT fk_chat_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Tin nhắn riêng. caption: chú thích tối đa 30 ký tự, chỉ người nhận thấy 5 giây rồi bị xóa (NULL), chỉ còn emoji
-- auto_for: tin do TRỢ LÝ ẢO của người gửi tự trả lời (nhãn "Trợ lý ảo"); giá trị = id tin đến được trả lời, NULL = người thật gõ.
--   UNIQUE => một tin chỉ bị trả lời tự động đúng một lần (kể cả nhiều tab / thiết bị).
--   Tin tự động không bao giờ bị trợ lý trả lời lại => hai người cùng bật cũng không tạo vòng lặp. Không đặt khóa ngoại cho auto_for
CREATE TABLE IF NOT EXISTS messages (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  from_uid BIGINT UNSIGNED NOT NULL,
  to_uid BIGINT UNSIGNED NOT NULL,
  content VARCHAR(500) NOT NULL,
  caption VARCHAR(30) NULL,
  created_at DATETIME NOT NULL,
  read_at DATETIME NULL,
  auto_for BIGINT UNSIGNED NULL DEFAULT NULL,
  INDEX idx_msg_from(from_uid,created_at),
  INDEX idx_msg_to(to_uid,created_at),
  UNIQUE KEY uq_msg_auto(auto_for),
  CONSTRAINT fk_msg_from FOREIGN KEY(from_uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_msg_to FOREIGN KEY(to_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 5. THÔNG BÁO (được tổng hợp từ likes/comments/follows...)
-- ---------------------------------------------------------------------

-- Thời điểm người dùng xem thông báo lần cuối
CREATE TABLE IF NOT EXISTS notif_seen (
  uid BIGINT UNSIGNED PRIMARY KEY,
  seen_at DATETIME NOT NULL,
  CONSTRAINT fk_notif_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Thông báo đã bị người dùng xóa (nút 3 chấm). notif_key = mã thông báo tổng hợp (vd 'l12', 'c5', 'f3'). Chỉ ẩn với riêng người đó
CREATE TABLE IF NOT EXISTS notif_hidden (
  uid BIGINT UNSIGNED NOT NULL,
  notif_key VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(uid,notif_key),
  CONSTRAINT fk_nh_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Trạng thái ĐÃ ĐỌC của từng thông báo (ghi khi bấm vào). Không có dòng = chưa đọc
CREATE TABLE IF NOT EXISTS notif_read (
  uid BIGINT UNSIGNED NOT NULL,
  notif_key VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(uid,notif_key),
  CONSTRAINT fk_nr_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 6. CỬA HÀNG PLUGIN, ĐỘI TRỢ LÝ ẢO (Asi-93)
-- ---------------------------------------------------------------------

-- Cửa hàng plugin: máy chủ chỉ lưu và phát lại VĂN BẢN mã, không bao giờ chạy (mã chỉ chạy trong iframe sandbox ở trình duyệt).
-- name duy nhất toàn cửa hàng (không phân biệt hoa/thường). ver tăng mỗi khi tác giả đăng lại với mã khác.
-- status 'hidden' = chủ trang đã ẩn, tác giả không đăng lại được. Xóa tài khoản tác giả thì plugin bị xóa theo
-- Giới hạn đăng (index.php): STORE_MIN_ACCOUNT_DAYS, STORE_MAX_PUBLISHED, STORE_PUBLISH_PER_DAY, STORE_DESC_MAX
CREATE TABLE IF NOT EXISTS plugin_store (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  author_uid BIGINT UNSIGNED NOT NULL,
  name VARCHAR(40) NOT NULL,
  descr VARCHAR(800) NOT NULL DEFAULT '',
  code MEDIUMTEXT NOT NULL,
  ver INT UNSIGNED NOT NULL DEFAULT 1,
  status ENUM('active','hidden') NOT NULL DEFAULT 'active',
  created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL,
  UNIQUE KEY uq_store_name(name),
  INDEX idx_store_author(author_uid),
  INDEX idx_store_list(status,updated_at),
  CONSTRAINT fk_store_author FOREIGN KEY(author_uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Mỗi người chỉ tính một lượt tải cho mỗi plugin
CREATE TABLE IF NOT EXISTS plugin_store_installs (
  store_id BIGINT UNSIGNED NOT NULL,
  uid BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY(store_id,uid),
  INDEX idx_psi_uid(uid),
  CONSTRAINT fk_psi_store FOREIGN KEY(store_id) REFERENCES plugin_store(id) ON DELETE CASCADE,
  CONSTRAINT fk_psi_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Đội trợ lý (AT): mỗi người tối đa ASSIST_MAX_TEAM (mặc định 3) trợ lý ảo, mỗi trợ lý là một phiên chạy riêng
-- (iframe sandbox + worker riêng, bộ nhớ riêng, plugin riêng), liên lạc/giao việc qua assistant.team.
-- is_leader: 1 = trưởng nhóm, NULL = thành viên. UNIQUE(uid,is_leader) => mỗi người đúng một trưởng nhóm (NULL được lặp)
-- role_desc: nhiệm vụ / chuyên môn (tối đa 120 ký tự), hiện cho các trợ lý khác để phân công
-- Người dùng chưa có trợ lý sẽ được tự tạo trợ lý mặc định "Asi-93" (trưởng nhóm) ở lần mở đầu tiên
CREATE TABLE IF NOT EXISTS assistants (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid BIGINT UNSIGNED NOT NULL,
  name VARCHAR(24) NOT NULL,
  avatar VARCHAR(32) NOT NULL DEFAULT '🤖',
  role_desc VARCHAR(120) NOT NULL DEFAULT '',
  is_leader TINYINT(1) NULL DEFAULT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_as_name(uid,name),
  UNIQUE KEY uq_as_leader(uid,is_leader),
  CONSTRAINT fk_as_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Plugin JavaScript của MỘT trợ lý (chỉ chủ sở hữu đọc/ghi). Mã KHÔNG chạy trên máy chủ, chỉ chạy trong iframe sandbox ở trình duyệt.
-- Giới hạn (index.php): ASSIST_MAX_PLUGINS / MỖI TRỢ LÝ, ASSIST_CODE_MAX byte / plugin, tên 1–40 ký tự, không trùng trong cùng trợ lý
-- store_id / store_ver: plugin cài từ cửa hàng (và phiên bản đã cài, để hiện nút "Cập nhật"). Sửa mã hoặc gỡ khỏi cửa hàng thì store_id về NULL
-- uq_ap_user_store(uid,store_id): một plugin cửa hàng chỉ cài cho MỘT trợ lý của cùng một người. NULL (tự viết) được lặp
CREATE TABLE IF NOT EXISTS assistant_plugins (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uid BIGINT UNSIGNED NOT NULL,
  assistant_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(40) NOT NULL,
  code MEDIUMTEXT NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  store_id BIGINT UNSIGNED NULL DEFAULT NULL,
  store_ver INT UNSIGNED NULL DEFAULT NULL,
  created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL,
  UNIQUE KEY uq_ap_name(assistant_id,name),
  UNIQUE KEY uq_ap_user_store(uid,store_id),
  INDEX idx_ap_store(store_id),
  CONSTRAINT fk_ap_user FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_ap_assistant FOREIGN KEY(assistant_id) REFERENCES assistants(id) ON DELETE CASCADE,
  CONSTRAINT fk_ap_store FOREIGN KEY(store_id) REFERENCES plugin_store(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;
