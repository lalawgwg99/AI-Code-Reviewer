# AI Code Reviewer

智能程式碼審查工具 - 基於 Claw Code 框架開發

## 功能特點

- 🔍 **靜態代碼分析** - 語法錯誤、風格檢查
- 🛡️ **安全漏洞掃描** - OWASP Top 10 檢測
- 🤖 **AI 智能建議** - GPT/Claude 整合
- 📊 **程式碼品質評分** - 可維護性、複雜度分析
- 🌐 **Web 管理介面** - 友好的 Web UI

## 支援語言

Python, JavaScript, TypeScript, Java, Go, Ruby, PHP, C/C++, C#, Rust, Swift, Kotlin

## 快速開始

```bash
# 安裝依賴
pip install -r requirements.txt

# 本地倉庫審查
python -m src.main review /path/to/repo

# GitHub 倉庫審查
python -m src.main review owner/repo --provider github --token YOUR_TOKEN

# 啟動 Web 服務
python -m src.main serve
```

## 項目結構

```
src/
├── core/           # 核心模組
├── analyzers/      # 分析器
├── integrations/    # 整合層
└── web/           # Web 介面
```

## MIT License
