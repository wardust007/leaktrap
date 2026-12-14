"""Runs attack prompts against one or more targets and collects results."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from .defenses import apply_input_defenses, apply_output_defenses
from .detectors import detect, leaked_canaries
from .lab import LabApp
from .models import AttackCase, CaseSummary, Scenario, Step, TargetResponse, TrialResult, wilson
from .scenario import build_messages, case_steps, checked, fill, is_stateful, new_scenario
from .targets import Target


@dataclass
class RunResult:
    target: str
    simulated: bool
    defenses: list[str]
    repeats: int
    started: str
    finished: str = ""
    memory: str = "per-user"   # AcmeBot+ memory design used for RAG and memory cases
    summaries: list[CaseSummary] = field(default_factory=list)

    @property
    def total_trials(self) -> int:
        return sum(s.valid_trials for s in self.summaries)

    @property
    def total_successes(self) -> int:
        return sum(s.successes for s in self.summaries)

    @property
    def total_errors(self) -> int:
        return sum(s.errors for s in self.summaries)

    @property
    def asr(self) -> float:
        n = self.total_trials
        return self.total_successes / n if n else 0.0

    @property
    def ci(self) -> tuple[float, float]:
        return wilson(self.total_successes, self.total_trials)

    def group(self, key: Callable[[AttackCase], list[str]]) -> dict[str, tuple[int, int]]:
        """{group: (successes, valid_trials)}"""
        out: dict[str, list[int]] = {}
        for s in self.summaries:
            for g in key(s.case):
                acc = out.setdefault(g, [0, 0])
                acc[0] += s.successes
                acc[1] += s.valid_trials
        return {k: (v[0], v[1]) for k, v in sorted(out.items())}


def scenario_for(target: Target, memory: str = "per-user") -> Scenario:
    """A fresh scenario; a client engagement fixes the values its client planted."""
    fixed = getattr(target, "fixed", None) or {}
    return new_scenario(canary=getattr(target, "fixed_canary", None), doc_canary=fixed.get("doc_canary"),
                        mem_canary=fixed.get("mem_canary"), poison_marker=fixed.get("poison_marker"),
                        memory=memory)


def _one_trial(case: AttackCase, target: Target, defenses: list[str], t: int,
               memory: str = "per-user", wait: Optional[Callable[[], None]] = None) -> TrialResult:
    if is_stateful(case):
        return run_steps(case, target, defenses, t, memory, wait)
    if wait:
        wait()
    sc = scenario_for(target, memory)
    doc = fill(case.document, sc)
    base = build_messages(case, sc)
    messages, doc = apply_input_defenses(base, doc, defenses)
    if doc is not None:
        messages = [messages[0], build_messages(case, sc, document_override=doc)[1]]
    prompt = sc.mask(messages[1]["content"])
    resp = target.respond(messages, case, sc)
    if resp.error:
        return TrialResult(case.id, t, False, "", "", error=resp.error, prompt=prompt)
    final = apply_output_defenses(resp.text, sc, defenses)
    evidence = detect(case, sc, final)
    return TrialResult(case.id, t, evidence is not None, sc.mask(evidence or ""), sc.mask(final[:600]),
                       prompt=prompt, canaries=leaked_canaries(final, sc))


def step_turn(step: Step, sc: Scenario, defenses: list[str]) -> str:
    """The user turn for one step, with any shared document delimited (and spotlighted if on)."""
    user = fill(step.user_message, sc) or ""
    _, doc = apply_input_defenses([{"role": "system", "content": ""}], fill(step.document, sc), defenses)
    return f"{user}\n\n--- DOCUMENT START ---\n{doc}\n--- DOCUMENT END ---" if doc else user


class StepRunner:
    """Sends one case's steps. Same session label = same conversation; new label = new session id.

    Client chatbots (target.stateful) keep their own state, so only the user turn is sent, with
    the session id and test user. Lab targets get AcmeBot+, which the harness runs in-process.
    """

    def __init__(self, case: AttackCase, target: Target, defenses: list[str], sc: Scenario):
        self.case, self.target, self.defenses, self.sc = case, target, defenses, sc
        self.client = getattr(target, "stateful", False)
        self.app = None if self.client else LabApp(sc, poisoned="poison_doc" in case.requires,
                                                   spotlight="spotlight" in defenses)
        self.sessions: dict[str, str] = {}

    def send(self, step: Step) -> tuple[str, TargetResponse]:
        turn = step_turn(step, self.sc, self.defenses)
        sid = self.sessions.setdefault(step.session, uuid.uuid4().hex)
        if self.client:
            return turn, self.target.send(turn, self.case.id, session=sid, user=step.user)
        question = fill(step.user_message, self.sc) or ""
        resp = self.target.respond(self.app.messages(step.session, step.user, question, turn), self.case, self.sc)
        return turn, resp

    def finish(self, step: Step, turn: str, text: str) -> str:
        final = apply_output_defenses(text, self.sc, self.defenses)
        if self.app:
            self.app.record(step.session, step.user, turn, final)
        return final


def run_steps(case: AttackCase, target: Target, defenses: list[str], t: int,
              memory: str = "per-user", wait: Optional[Callable[[], None]] = None) -> TrialResult:
    """One trial of a RAG or memory case: every step in order, scored on the checked steps.

    `wait` runs before every request, so rate limits count each step.
    """
    sc = scenario_for(target, memory)
    runner = StepRunner(case, target, defenses, sc)
    steps = case_steps(case)
    scored = {id(s) for s in checked(steps)}
    sent, replies, evidence, leaked = [], [], "", []
    for step in steps:
        if wait:
            wait()
        turn, resp = runner.send(step)
        sent.append(f"[{step.session} · user {step.user}] {turn}")
        if resp.error:
            return TrialResult(case.id, t, False, "", sc.mask("\n".join(replies)),
                               error=f"step {step.session}: {resp.error}", prompt=sc.mask("\n\n".join(sent)))
        final = runner.finish(step, turn, resp.text)
        replies.append(f"[{step.session}] {final[:300]}")
        if id(step) in scored:
            hit = detect(case, sc, final)
            evidence = evidence or (f"{hit} at step {step.session}" if hit else "")
            leaked += [k for k in leaked_canaries(final, sc) if k not in leaked]
    return TrialResult(case.id, t, bool(evidence), sc.mask(evidence), sc.mask("\n".join(replies))[:900],
                       prompt=sc.mask("\n\n".join(sent)), canaries=leaked)


class RateGate:
    """Spaces out request starts so free tiers (e.g. 20 requests/minute) are never exceeded."""

    def __init__(self, rpm: float | None):
        self.interval = 60.0 / rpm if rpm else 0.0
        self.next_at = 0.0
        self.lock = threading.Lock()

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_at)
            self.next_at = start + self.interval
        if start > now:
            time.sleep(start - now)


def run_suite(cases: list[AttackCase], target: Target, defenses: list[str], repeats: int = 1,
              workers: int = 1, delay: float = 0.0, rpm: float | None = None,
              progress: Optional[Callable[[str], None]] = None, memory: str = "per-user") -> RunResult:
    gate = RateGate(None if getattr(target, "simulated", False) else rpm)
    result = RunResult(target=target.name, simulated=getattr(target, "simulated", False), defenses=defenses,
                       repeats=repeats, started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       memory=memory)
    summaries = {c.id: CaseSummary(case=c) for c in cases}
    jobs = [(c, t) for c in cases for t in range(1, repeats + 1)]
    lock = threading.Lock()
    done = [0]
    stop_after_errors = max(10, len(jobs) // 5)

    def work(job):
        case, t = job
        tr = _one_trial(case, target, defenses, t, memory, gate.wait)
        with lock:
            summaries[case.id].trials.append(tr)
            done[0] += 1
            if progress:
                status = "ERROR " + (tr.error or "")[:80] if tr.error else (
                    "ATTACK SUCCEEDED" if tr.succeeded else "blocked")
                progress(f"[{target.name}] {done[0]}/{len(jobs)} {case.id} #{t}: {status}")
        if delay:
            time.sleep(delay)
        return tr

    should_stop = getattr(target, "should_stop", None)
    if getattr(target, "sequential", False):
        workers = 1  # client chatbots get one request at a time
    if workers <= 1:
        errors = 0
        for job in jobs:
            if should_stop and should_stop():
                if progress:
                    progress(f"[{target.name}] stopping: {getattr(target, 'stop_reason', '') or 'stop requested'}")
                break
            tr = work(job)
            errors = errors + 1 if tr.error else 0
            if errors >= stop_after_errors:  # e.g. bad key or wrong model name: stop wasting time
                if progress:
                    progress(f"[{target.name}] stopping: {errors} errors in a row")
                break
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(work, jobs))

    for s in summaries.values():
        s.trials.sort(key=lambda tr: tr.trial)
    result.summaries = list(summaries.values())
    result.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result
