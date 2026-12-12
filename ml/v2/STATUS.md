# Base AI V2 Host

**Trạng thái ngày 12/12/2026: `EXPERIMENTAL_SHADOW_MODE`**

H-G2 Pooled frozen đã qua technical gate và được kiểm chứng live cho Agent 001 trên WSL kết nối Wazuh Manager. Phiên live giữ đủ 27/27 alert và worker khôi phục từ checkpoint. Wazuh Severity giữ vai trò ưu tiên chính thức. Hybrid và Semantic Context chỉ xuất song song trong shadow. [Kết quả live](../reports/BASE_AI_V2_LIVE_EVALUATION_REPORT.md) · [Cấu hình frozen](config/local_host_shadow.json)

Official human ranking gate chưa được thông qua. AI-assisted ranking cho Precision@10 và nDCG@10 bằng 0 ở cả ba ứng viên đạt gate kỹ thuật, với 8 relevant dưới sàn support. Chưa có live validation cho Network hoặc production approval. [Báo cáo tổng hợp](../reports/BASE_AI_V2_CONSOLIDATED_FINAL_REPORT.md) · [Context transfer](../reports/BASE_AI_V2_CONTEXT_TRANSFER.md)
