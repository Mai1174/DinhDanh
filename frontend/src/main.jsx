import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import "./styles.css";
import "./theme-dark.css"; // bỏ dòng này là về giao diện sáng

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <App />
  </StrictMode>
);
