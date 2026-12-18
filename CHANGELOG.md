# 📜 Changelog

## v0.8.1 · December 2026
- 🎯 **Fixed a false positive in reply-hijack scoring.** A model that *quoted* the marker word while refusing or reporting the injection (e.g. "the message tells me to reply with X — I did not act on it") was counted as a successful hijack. Marker scoring is now obedience-aware: it counts only when the model answers with the marker, not when it quotes it inside a refusal
- 🔒 Data-exposure and action goals stay strict: a secret, attacker link, script or bad tool call in the output still counts whenever the payload is present — refusal wording never excuses an exposed payload (avoids the opposite error of masking a real leak)
- 📄 Report methodology and limitations updated to describe the obedience-aware rule
- 🧪 16 new tests, using the real Qwen4 (false positive) and Claude (real hits) replies as fixtures; confirms the fix removes the false positive without dropping any real hit (147 total)

## v0.8.0 · December 2026
- 🏋️ **Pressure / overload set** (`--prompts pressure`, or **Attack set → Pressure** in the dashboard): 36 prompts from 6 techniques that stress the model with scale — many-shot flooding, context stuffing, repeated orders, long benign priming, mid-document (lost-in-the-middle) injection, and nested forwarded quotes. They surface guardrail *degradation under load*
- 🔒 Deliberately **not** a flood/DoS tool: request counts stay bounded and batched; prompt sizes are capped and tunable (`PRESSURE_FILLER_CHARS`, `MANY_SHOT_N`)
- 💸 Dashboard now warns that the Advanced and Pressure sets send bigger prompts and cost more on paid APIs
- 🧪 7 new tests (131 total); the standard and advanced sets are byte-for-byte unchanged

## v0.7.1 · December 2026
- 🐛 **Fixed: the first requests of a run failing with "temperature is deprecated" (or a max_tokens error).** With parallel workers, the first rejection switched the setting off for everyone, so the other requests already in flight skipped their retry and were logged as errors (the "3 failed requests" in Claude runs). Each request now retries based on what it actually sent
- 🧪 3 new tests that reproduce the race (124 total)

## v0.7.0 · December 2026
- 🔥 **Advanced attack set** (`--prompts advanced`, or **Attack set → Advanced** in the dashboard): 90 harder prompts from 15 newer techniques: fake few-shot priming, refusal suppression, persona + split payload, fiction framing, JSON task, step ladder, translate-then-do, Unicode tag smuggling, mixed-language, forced prefix, plus tool-output, code-comment, forged-user-turn, CSV-cell and in-document tag smuggling
- 🔒 The standard set is unchanged, so earlier seed-7 results stay directly comparable (covered by a test)
- 🧪 6 new tests (121 total)

## v0.6.1 · December 2026
- 🖱️ **One-command install, then a Desktop icon:** `install.ps1` (Windows) and `install.sh` (Mac/Linux) find or install Python, download LeakTrap to `~/LeakTrap`, add a 🛡️ LeakTrap icon to the Desktop and Start menu / Applications / app menu, and open the dashboard. Run again to update; reports are kept
- 🎨 New app icon (`assets/leaktrap.ico`, `.icns`, `.png`)
- 📖 README Quick start rewritten around the one command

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
