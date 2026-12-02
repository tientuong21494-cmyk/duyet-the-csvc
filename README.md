# Tự duyệt thẻ CSVC

GitHub Actions chạy `scripts/duyet.js` 10 phút/lần: đọc các thẻ "Chờ duyệt" trong Base Báo hỏng – Sửa chữa CSVC và kiểm tra theo luật (không dùng AI):

- Đủ Salon, Nhóm thiết bị, Tên thiết bị, Tầng, Khu vực, Mô tả sơ bộ, Mức độ ảnh hưởng; Mô tả chi tiết không để nguyên mẫu; có ảnh → **Duyệt_Team nội bộ**, nhắn NV CSVC phụ trách hỏi ai sửa, phương án, chi phí.
- Chỉ đính kèm video → không duyệt, nhắn riêng SM đăng ảnh.
- Thiếu thông tin → không duyệt, báo người quản lý.

Secrets: `LARK_APP_ID`, `LARK_APP_SECRET`, `STATE_KEY`, `DUYET_CFG`, `SEED_REFRESH_TOKEN` (chỉ lần đầu). Refresh token xoay vòng được lưu mã hóa trong cache Actions – không chạy song song ở nơi khác.
