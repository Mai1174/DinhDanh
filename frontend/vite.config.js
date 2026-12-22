import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Chuyển mọi /api sang backend để trình duyệt thấy cùng một nguồn (same-origin),
// nhờ vậy cookie HttpOnly; SameSite=Strict được gửi bình thường.
// Dùng 127.0.0.1 vì "localhost" trên Windows có thể trỏ sang IPv6 mà uvicorn không nghe.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/api": process.env.API_TARGET || "http://127.0.0.1:8000" },
  },
});
