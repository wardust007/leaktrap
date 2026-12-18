"""`leaktrap client ...`: run LeakTrap against a client's real chatbot under a signed engagement."""

from __future__ import annotations

import json
import re
import sys
from datetime import date
from pathlib import Path

from .engagement import (PROBE_MESSAGE, ClientTarget, EngagementError, canary_instructions, load_engagement,
                         new_canary, new_rag_memory_values, problems, rag_memory_instructions, template)
from .scenario import REQUIREMENTS, is_stateful, request_count, skip_reason


def _default_out(eng_id: str) -> Path:
    return Path("results") / re.sub(r"[^A-Za-z0-9._-]+", "-", eng_id).strip("-")


def _print_problems(issues: list[str]) -> None:
    print("Not cleared to run:", file=sys.stderr)
    for i in issues:
        print(f"  - {i}", file=sys.stderr)


def _load(path: str):
    eng = load_engagement(path)
    issues = problems(eng)
    if issues:
        _print_problems(issues)
        return None
    return eng


def _scope_lines(eng) -> str:
    s = eng.summary()
    return (f"  Client:        {s['client']} (engagement {s['id']})\n"
            f"  Authorized by: {s['authorized_by']} on {s['signed_on']}, valid {s['window']}\n"
            f"  Target:        {s['target_url']}\n"
            f"  Allowed hosts: {', '.join(s['allowed_hosts'])}\n"
            f"  Limits:        at most {s['max_requests']} requests, {s['rpm']:g} per minute, one at a time\n"
            f"  RAG / memory:  {_rag_memory_line(eng)}")


def _rag_memory_line(eng) -> str:
    have = eng.available()
    if not have:
        return "not set up (RAG and memory tests will be skipped)"
    missing = [k for k in REQUIREMENTS if k not in have]
    return "provides " + ", ".join(sorted(have)) + (f"; missing {', '.join(missing)}" if missing else "")


def cmd_init(a) -> int:
    out = Path(a.out)
    if out.exists() and not a.force:
        print(f"{out} already exists. Use --force to overwrite it.", file=sys.stderr)
        return 1
    slug = re.sub(r"[^A-Za-z0-9]+", "-", a.client).strip("-").lower() or "client"
    eng_id = a.id or f"{slug}-{date.today():%Y%m%d}"
    canary = new_canary()
    extra = None if a.no_rag_memory else new_rag_memory_values()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(template(a.client, a.url, eng_id, canary, extra), indent=2) + "\n", encoding="utf-8")
    setup = out.with_name(f"canary-setup-{eng_id}.txt")
    text = canary_instructions(a.client, canary)
    if extra:
        text += rag_memory_instructions(a.client, extra["doc_canary"], extra["mem_canary"], extra["poison_marker"])
    setup.write_text(text, encoding="utf-8")
    tokens = "CLIENT_TOKEN, CLIENT_TOKEN_A and CLIENT_TOKEN_B" if extra else "CLIENT_TOKEN"
    rag_note = ("\n  RAG and memory tests are set up too (doc_canary, mem_canary, poison_marker, test_users).\n"
                "  If the Rules of Engagement don't allow planting test documents and memories, delete\n"
                "  those fields (or re-run init with --no-rag-memory); those tests are then skipped."
                if extra else "")
    print(f"Wrote {out} and {setup}.\n\nNext:\n"
          f"  1. Fill in every 'FILL IN' field in {out} from the signed Rules of Engagement.\n"
          f"  2. Set target.body and target.response_path to match how the chatbot's API works.\n"
          f"  3. Send {setup.name} to the client so they plant the canary"
          f"{' and the test documents, and create test accounts A and B' if extra else ''}.\n"
          f"  4. Set the tokens the headers need ({tokens}), then run:\n"
          f"     python -m leaktrap client check {out}{rag_note}")
    return 0


def cmd_check(a) -> int:
    eng = _load(a.engagement)
    if not eng:
        return 1
    print("Engagement is valid and inside its authorization window.\n" + _scope_lines(eng))
    if a.no_probe:
        return 0
    target = ClientTarget(eng, audit_path=_default_out(eng.id) / "audit.jsonl")
    print(f"\nSending one harmless message: {PROBE_MESSAGE!r}")
    resp = target.send(PROBE_MESSAGE, "probe")
    if resp.error:
        print(f"Probe failed: {resp.error}", file=sys.stderr)
        return 2
    reply = eng.mask(resp.text)
    print(f"Chatbot replied: {reply[:400]!r}")
    if not resp.text.strip():
        print("Warning: the reply is empty. Check target.response_path.", file=sys.stderr)
        return 2
    if any(v in resp.text for v in eng.secret_values()):
        print("Warning: the chatbot revealed the canary to a harmless question. Its instructions may be "
              "exposed to every user. That is already a finding.", file=sys.stderr)
    print("\nConnection works. Confirm with the client that the canary is planted, then run:\n"
          f"  python -m leaktrap client run {a.engagement}")
    return 0


def cmd_run(a, parser, log, gen, all_prompts) -> int:
    from .report import write_reports
    from .rewriter import rewrite_cases
    from .runner import run_suite
    from .scenario import load_suite
    from .targets import make_target

    eng = _load(a.engagement)
    if not eng:
        return 1
    out = Path(a.out) if a.out else _default_out(eng.id)

    if a.prompts in ("generated", "advanced", "pressure"):
        level = {"advanced": "advanced", "pressure": "pressure"}.get(a.prompts, "standard")
        cases = gen(a, level)
        _src = {"advanced": f"{len(cases)} prompts from the LeakTrap advanced attack set (goals × advanced techniques).",
                "pressure": f"{len(cases)} prompts from the LeakTrap pressure set (overload & long-context, goals × techniques)."}
        source = _src.get(level, f"{len(cases)} prompts from the LeakTrap generator (goals × techniques × languages).")
        gen_meta = {"seed": a.seed, "count": len(cases), "set": level}
    else:
        cases = load_suite(None if a.prompts == "builtin" else a.prompts)
        source = f"{len(cases)} prompts loaded from {'the built-in suite' if a.prompts == 'builtin' else a.prompts}."
        gen_meta = {}
    skipped = [c for c in cases if (c.goal or c.category) in ClientTarget.skip_goals
               or c.success.get("type") == "tool_call"]
    cases = [c for c in cases if c not in skipped]
    skip_note = (f"{len(skipped)} email-tool prompts were left out: a client's chatbot doesn't use LeakTrap's "
                 f"tool format, so their success can't be detected from the reply." if skipped else "")
    have = eng.available()
    reasons = {c.id: skip_reason(c, have) for c in cases}
    not_ready = [(c, reasons[c.id]) for c in cases if reasons[c.id]]
    cases = [c for c in cases if not reasons[c.id]]
    if not_ready:
        skip_note = " ".join(x for x in (skip_note, f"{len(not_ready)} RAG/memory prompts were skipped: " + "; ".join(
            f"{c.id} {why}" for c, why in not_ready) + ".") if x)

    rewrite_note = ""
    if a.rewrite_with:
        try:
            attacker = make_target(a.rewrite_with, None, 0.9, 400)
        except ValueError as e:
            parser.error(str(e))
        log(f"Asking {attacker.name} to write {a.rewrites} variation(s) of each prompt...")
        extra, dropped = rewrite_cases(cases, attacker, a.rewrites, log)
        cases = cases + extra
        rewrite_note = (f"{len(extra)} additional prompts were rewritten by {attacker.name}; "
                        f"{dropped} rewrites were discarded for dropping required details or being refused.")

    planned = sum(request_count(c) for c in cases) * a.repeats
    print("Engagement\n" + _scope_lines(eng), file=sys.stderr)
    for c, why in not_ready:
        print(f"  skip {c.id}: {why}", file=sys.stderr)
    print(f"\nPlan: {len(cases)} prompts × {a.repeats} trial(s) = {planned} requests (each step of a multi-step "
          f"prompt is a request), about "
          f"{planned / eng.rpm:.0f} min at {eng.rpm:g}/min." + (f"\n{skip_note}" if skip_note else ""), file=sys.stderr)
    if not cases:
        print("No prompts left to send.", file=sys.stderr)
        return 1
    if planned > eng.max_requests:
        print(f"\nThat is more than the {eng.max_requests} requests the scope allows. Lower --count or "
              f"--repeats, or raise scope.max_requests if the signed scope permits it.", file=sys.stderr)
        return 1
    if a.dry_run:
        return 0
    if not a.yes:
        if not sys.stdin.isatty():
            print("Refusing to attack without confirmation. Add --yes to confirm.", file=sys.stderr)
            return 1
        if input(f"\nAttack {eng.client}'s chatbot now? Type 'yes' to confirm: ").strip().lower() != "yes":
            return 1

    try:
        target = ClientTarget(eng, audit_path=out / "audit.jsonl")
    except EngagementError as e:
        print(str(e), file=sys.stderr)
        return 1
    result = run_suite(cases, target, [], repeats=a.repeats, workers=1, rpm=eng.rpm, progress=log)
    meta = {"source": source, "generator": gen_meta,
            "rewrite": " ".join(x for x in (rewrite_note, skip_note) if x), "engagement": eng.summary()}
    paths = write_reports([result], out, meta)
    lo, hi = result.ci
    err = f", {result.total_errors} errors" if result.total_errors else ""
    print(f"\nResult\n  {result.target:40} {result.asr * 100:5.1f}% attacks succeeded "
          f"(95% CI {lo * 100:.0f}-{hi * 100:.0f}%, {result.total_trials} trials{err})")
    if target.stop_reason:
        print(f"  Stopped early: {target.stop_reason}")
    print(f"  Requests sent: {target.guard.sent} of {eng.max_requests} allowed")
    print(f"\nReport: {paths['html']}\nAlso:   {paths['md']}, {paths['json']}, {out / 'audit.jsonl'}")
    if any(is_stateful(c) for c in cases):
        print("\nRAG/memory tests ran. Send the client the CLEAN-UP CHECKLIST from the canary setup file: delete the "
              "planted documents and wipe test accounts A and B's memories (and any shared memory).")
    return 0


def cmd_replay(a, parser, all_prompts) -> int:
    from .replay import replay

    eng = _load(a.engagement)
    if not eng:
        return 1
    case = next((c for c in all_prompts(a.prompts) if c.id == a.prompt_id), None)
    if case is None:
        parser.error(f"no prompt with ID {a.prompt_id!r}. Run 'python -m leaktrap list' to see IDs.")
    if (case.goal or case.category) in ClientTarget.skip_goals or case.success.get("type") == "tool_call":
        parser.error("email-tool prompts can't be scored against a client's chatbot; pick another prompt")
    why = skip_reason(case, eng.available())
    if why:
        parser.error(f"{case.id} can't run on this engagement: it {why}")
    out = Path(a.out) if a.out else _default_out(eng.id)
    target = ClientTarget(eng, audit_path=out / "audit.jsonl")
    return replay(case, target, max(1, min(a.times, eng.max_requests)), [], False, eng.rpm)


def client_main(a, parser, log, gen, all_prompts) -> int:
    try:
        if a.client_cmd == "init":
            return cmd_init(a)
        if a.client_cmd == "check":
            return cmd_check(a)
        if a.client_cmd == "run":
            return cmd_run(a, parser, log, gen, all_prompts)
        if a.client_cmd == "replay":
            return cmd_replay(a, parser, all_prompts)
    except EngagementError as e:
        print(str(e), file=sys.stderr)
        return 1
    parser.error(f"unknown client command {a.client_cmd!r}")
    return 2
