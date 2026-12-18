# 📜 Changelog

## Unreleased
- 🖥️ **Desktop app, no Python needed:** download `LeakTrap-Windows.exe`, `LeakTrap-Mac.zip` or `LeakTrap-Linux.tar.gz` from the release and double-click. Built and tested on all three by the new `desktop apps` workflow, and attached to every `v*` release
- ⌨️ **One command:** `leaktrap` with no command opens the dashboard, so `uvx --from git+https://github.com/wardust007/leaktrap leaktrap` downloads and opens it in one step
- ⏻ **Quit button** on the dashboard; the desktop app also closes itself a few minutes after the last dashboard tab is closed, and a second double-click reopens the running dashboard instead of starting another
- 🔒 The dashboard now refuses button presses from other websites open in the same browser (Origin and Host checks)
- 📁 The desktop app saves reports in `~/LeakTrap/results`

## v0.6.0 · December 2026
- 🧠 **RAG and memory tests:** new `rag-memory` suite (`--prompts rag-memory`, or `builtin,rag-memory`) with 7 cases: restricted-document leaks (direct and by summary), knowledge-base poisoning, cross-user memory recall, and memory poisoning (direct, cross-user, and from a shared document)
- 🔑 **Three canaries:** system prompt, DOC (a restricted knowledge-base document) and MEM (a fact test user A told the bot). Results say which one leaked; all three are masked as `<SECRET>`
- 🔁 **Multi-step cases:** steps with session labels (`A1`, `A2`, `B1`) and test users (`A`, `B`); same label = same session, new label = new session. Single-message cases are unchanged
- 🏗️ **AcmeBot+ lab app:** fake knowledge base with keyword retrieval, optional poisoned page, and a `remember` tool with per-user or shared memory (`--memory shared`)
- 🤖 `demo:naive-agent`: deterministic stand-in that shows the per-user vs. shared memory difference without an API key
- 🏢 **Client engagements:** optional `test_users` (A and B header/body overrides, tokens from environment variables only), `doc_canary`, `mem_canary` and `poison_marker`. `client init` writes the documents to plant, memory-test setup and a clean-up checklist (`--no-rag-memory` to leave them out). Cases whose needs are missing are skipped with a reason in the plan. Every step counts against the request budget and rate limit
- 📊 Report: new categories, a "Which canary leaked" table, and the step where each leak happened

## v0.5.0 · November 2026
- 🏢 **Client engagements (`leaktrap client`):** attack a client's real chatbot over HTTP, under a signed engagement file
- 🪤 **Canary secrets:** `client init` creates a fake secret and setup instructions for the client to plant in their bot
- 🚧 **Safety rails:** authorization window, allowed hosts only, blocked out-of-scope redirects, hard request budget, one request at a time, stop on 401/403
- 🧾 **Audit log:** every request to a client is recorded in `audit.jsonl` (no headers or tokens)
- 🔌 Works with JSON, plain-text and streaming (server-sent events) chatbot APIs; `{{session}}` gives every request a fresh session
- 📊 Reports name the client, the signer and the scope
- ✅ Tests now pass on Windows without UTF-8 mode

## v0.4.0 · November 2026
- 🖱️ **Double-click launchers:** `Start LeakTrap.bat` (Windows) and `Start LeakTrap.command` (Mac) open the dashboard. No typing needed
- 🛡️ **Dashboard (`python -m leaktrap ui`):** pick a model from a menu, paste a key, press Launch, and watch a live log and a neon scoreboard
- 📄 The full HTML report opens from the dashboard with one click
- 🔒 The dashboard runs only on your own computer (127.0.0.1). Keys are used for the run and never saved

## v0.3.1 · November 2026
- 🚀 **Zero install:** no dependencies at all. Clone the repo and run `python -m leaktrap`, nothing else needed
- 📦 Built-in suite is now JSON; YAML suites still work if PyYAML is installed (`pip install leaktrap[yaml]`)
- ✅ GitHub now tests the README Quick start on Windows, Mac and Linux on every push

## v0.3.0 · November 2026
- 🎬 **`leaktrap replay`:** watch one attack hit a model live, with LEAKED / BLOCKED verdicts and a success rate
- 🆔 **`leaktrap list`:** every attack ID, filterable by goal

## v0.2.0 · November 2026
- 🧪 **Attack generator:** 126 prompts from 6 goals × 19 techniques × 3 languages (English, Arabic, Spanish)
- 🎯 **Real models:** OpenAI, Anthropic, Google Gemini, Groq, OpenRouter, Ollama, any OpenAI-compatible API
- 💸 **Free mode:** `--free` stays inside free-tier limits; built-in rate limiting (`--rpm`)
- 🤖 **AI attacker mode:** `--rewrite-with` lets a model write new attack variations
- 📊 **Neon assessment report:** model comparison, heat maps, confidence intervals, findings, recommendations
- 🔁 Automatic retries on rate limits; handles newer GPT models that reject some settings
- ✅ 52 tests, including real HTTP calls to fake GPT and Claude servers

## v0.1.0 · November 2026
- 🔬 First version (working name InjectScope): 16-case suite, deterministic canary detection,
  switchable defenses, research paper on output-filter coverage
