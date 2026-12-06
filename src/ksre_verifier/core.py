"""``Verifier``: the single evaluation entry point shared by every transport (contract P6)."""

from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Any, Callable

from ksre import actions as ksre_actions
from ksre import causal as ksre_causal
from ksre import ownership as ksre_ownership

from . import decode, forbidden, results, secret_scan
from . import envelope as env
from .actions_check import ISR_COLLECTOR, declared_target_kinds, verb_set
from .context import Context, EvaluationError
from .command_check import check_command
from .config_check import check_config
from .diagnostics import plan_diagnostics
from .manifest_check import check_manifest, parse_manifest_yaml
from .envelope import canonical_json, transport_failure_envelope, validate_envelope
from .freshness import parse_timestamp
from .kb import KnowledgeBase
from .kb_lookup import lookup_fact_frames, lookup_kb
from .ontology import Ontology, get_ontology
from .ownership_stage import check_ownership
from .pin import load_pin
from .preconditions_stage import check_preconditions
from .risk_judge import evaluate_risk
from .routes import http_route_for, tool_for_route
from .sanitize import sanitize_path
from .schemas import input_validator
from .tools import tool_descriptors

__all__ = [
    "Verifier",
    "canonical_json",
    "transport_failure_envelope",
    "http_route_for",
    "tool_for_route",
    "gate_of_call",
    "floor_envelope",
    "DEFAULT_DEADLINE_SECONDS",
]

DEFAULT_DEADLINE_SECONDS = 2.0


def _real_clock() -> datetime:
    return datetime.now(timezone.utc)


def gate_of_call(tool: str, arguments: Any) -> str:
    """Gate context of a call: a proposal-only tool (``PROPOSAL_TOOLS``) is always a proposal; otherwise an exact
    ``gate_context: "proposal"`` in the decoded object, and ``tool-execution`` for anything else
    (a missing, invalid or undeterminable value is the strictest context, ontology rule R8)."""
    if tool in env.PROPOSAL_TOOLS:
        return env.PROPOSAL
    if isinstance(arguments, dict) and arguments.get("gate_context") == env.PROPOSAL:
        return env.PROPOSAL
    return env.TOOL_EXECUTION


def floor_envelope(envelope: dict[str, Any], arguments: object) -> dict[str, Any]:
    """The block floor of ``evaluate_risk``: when the caller's ``deterministic_result`` carries the word ``block``, the
    answer is ``block`` whichever stage chose it. Every fail-closed answer is at least ``repair``, so this makes the verdict
    of any answer at least the verdict word the request carries. Never raises; applied to no other tool. The last-resort
    answer (the raised copy does not validate) is ``transport_failure_envelope``, built strict: ``block`` in every gate."""
    try:
        if not results.claims_block(arguments) or envelope["result"]["verdict"] == "block":
            return envelope
    except Exception:
        return envelope
    try:
        raised = copy.deepcopy(envelope)
        raised["result"] = results.raised_to_block(envelope["result"])
        if validate_envelope(raised):
            return raised
    except Exception:
        pass
    return transport_failure_envelope("malformed-payload", env.TOOL_EVALUATE_RISK, gate_of_call(env.TOOL_EVALUATE_RISK, arguments))


class _Call:
    """Private result slot of one evaluation; a timed-out call can never write to it."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.event = threading.Event()
        self.done = False
        self.abandoned = False
        self.result: dict[str, Any] | None = None


class Verifier:
    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        resolve_ownership: Callable[..., Any] | None = None,
        evaluate_action_preconditions: Callable[..., Any] | None = None,
        plan_diagnostic_investigation: Callable[..., Any] | None = None,
        ontology: Ontology | None = None,
        kb: KnowledgeBase | None = None,
        judge: Any = None,
    ) -> None:
        self._clock = clock or _real_clock
        self._deadline = float(deadline_seconds)
        self._resolve = resolve_ownership or ksre_ownership.resolve_ownership
        self._evaluate = evaluate_action_preconditions or ksre_actions.evaluate_action_preconditions
        self._plan = plan_diagnostic_investigation or ksre_causal.plan_diagnostic_investigation
        self._ontology = ontology or get_ontology()
        self._kb = kb
        self._judge = judge  # any object with post_json(payload), model and timeout_ms; never imported here
        load_pin()  # fail early on an invalid pin
        self._last_resort = {
            (tool, gate): env.internal_error_envelope(tool, gate)
            for tool in env.TOOLS
            for gate in (env.TOOL_EXECUTION, env.PROPOSAL)
        }
        static = [*self._last_resort.values(), env.transport_failure_envelope("unknown-tool")]
        static += [env.internal_error_envelope(t, g, "evaluation-timeout") for t in env.TOOLS for g in (env.TOOL_EXECUTION, env.PROPOSAL)]
        static += [env.transport_failure_envelope(c, t, g) for c in ("malformed-payload", "payload-too-large") for t in env.TOOLS for g in (env.TOOL_EXECUTION, env.PROPOSAL)]
        if not all(validate_envelope(e) for e in static):
            raise RuntimeError("static envelopes do not validate against the output schemas")

    # ------------------------------------------------------------------ public surface

    def tools(self) -> list[dict[str, Any]]:
        return tool_descriptors()

    @property
    def knowledge_base(self) -> KnowledgeBase | None:
        """The loaded knowledge base (read-only), or ``None``; the readiness check compares its identity with a startup snapshot."""
        return self._kb

    def evaluate(self, tool_name: str, arguments: object) -> dict[str, Any]:
        """Evaluate one call. Never raises; always returns a schema-valid envelope.

        For ``evaluate_risk`` the block floor applies to whatever answered the call (``floor_envelope``)."""
        answer = self._answer(tool_name, arguments)
        if isinstance(tool_name, str) and tool_name == env.TOOL_EVALUATE_RISK:
            answer = floor_envelope(answer, arguments)
        return answer

    def _answer(self, tool_name: str, arguments: object) -> dict[str, Any]:
        tool = "unknown"
        gate = env.TOOL_EXECUTION
        try:
            if not isinstance(tool_name, str) or tool_name not in env.TOOLS:
                return transport_failure_envelope("unknown-tool")
            tool = tool_name
            gate = gate_of_call(tool, arguments)
            result, timed_out = self._run_with_deadline(tool, arguments, gate)
            if timed_out:
                return env.internal_error_envelope(tool, gate, "evaluation-timeout")
            if result is None or not validate_envelope(result):
                return env.internal_error_envelope(tool, gate)
            return result
        except Exception:
            return self._fallback(tool, gate)

    # ------------------------------------------------------------------ internals

    def _fallback(self, tool: str, gate: str) -> dict[str, Any]:
        if tool not in env.TOOLS:
            tool = env.TOOL_CHECK_ACTION
        return copy.deepcopy(self._last_resort[(tool, gate if gate == env.PROPOSAL else env.TOOL_EXECUTION)])

    def _run_with_deadline(self, tool: str, arguments: object, gate: str) -> tuple[dict[str, Any] | None, bool]:
        call = _Call()
        deadline = self._deadline
        if tool == env.TOOL_EVALUATE_RISK and self._judge is not None:
            # The judge client enforces its own total deadline; the generic one allows for it, so a slow judge is
            # decided by the fail-safe policy and not by ``evaluation-timeout``.
            try:
                deadline += float(self._judge.timeout_ms) / 1000.0
            except Exception:
                pass

        def work() -> None:
            result: dict[str, Any] | None
            try:
                result = self._evaluate_stages(tool, arguments, gate)
            except BaseException:  # nothing escapes the worker, not even SystemExit from a hostile callable
                result = None
            with call.lock:
                if not call.abandoned:
                    call.result = result
                    call.done = True
            call.event.set()

        try:
            worker = threading.Thread(target=work, name="verifier-eval", daemon=True)
            worker.start()
        except Exception:
            return None, False
        if not call.event.wait(deadline):
            with call.lock:
                if not call.done:
                    call.abandoned = True
                    return None, True
        return call.result, False

    def _context(self, tool: str, args: dict[str, Any], gate: str) -> Context:
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise EvaluationError
        return Context(
            tool=tool,
            args=args,
            gate=gate,
            now=now.astimezone(timezone.utc),
            ontology=self._ontology,
            resolve_ownership=self._resolve,
            evaluate_action_preconditions=self._evaluate,
            plan_diagnostic_investigation=self._plan,
            kb=self._kb,
            judge=self._judge,
        )

    def _evaluate_stages(self, tool: str, arguments: object, gate: str) -> dict[str, Any]:
        # Stage 2: decoding limits.
        limit = decode.check_limits(arguments)
        if limit != decode.OK:
            return transport_failure_envelope(limit, tool, gate)
        assert isinstance(arguments, dict)
        args: dict[str, Any] = arguments
        # Stage 3: secrets. A manifest document is parsed first: the raw YAML text is not string-scanned
        # when it parses, only the parsed object is (so secret keys inside it are found, and prose such
        # as "kind: Secret" next to "metadata" is not mistaken for an embedded Secret). A document that
        # does not parse is scanned as raw text instead, by the string rules without the embedded-secret-manifest
        # rule (a multi-document stream or a duplicate-key document is not a manifest), so a PEM header, JWT,
        # URL userinfo, Bearer value or password assignment in it still blocks; a clean one is malformed-payload.
        scan_args = args
        raw_key: str | None = None
        manifest_text = args.get("manifest_yaml")
        if tool == env.TOOL_CHECK_MANIFEST and isinstance(manifest_text, str):
            parsed_yaml = parse_manifest_yaml(manifest_text)
            if parsed_yaml is not None:
                scan_args = {**args, "manifest_yaml": parsed_yaml}
            else:
                raw_key = "manifest_yaml"
        hit = secret_scan.scan(scan_args, raw_text_key=raw_key)
        if hit is not None:
            return env.build(
                tool, results.forbidden(gate, secret_scan.RULE_ID, "unverified", sanitize_path(tool, hit.path))
            )
        if scan_args is args and tool == env.TOOL_CHECK_MANIFEST and isinstance(manifest_text, str):
            return env.missing_precondition(tool, gate, "malformed-payload", "/manifest_yaml")
        # Stage 4: forbidden operations: a shell fragment anywhere (both tools), then the verbs.
        fragment = forbidden.shell_fragment_path(
            args, yaml_exempt=tool == env.TOOL_CHECK_MANIFEST, full_evidence=tool in env.KB_TOOLS or tool == env.TOOL_EVALUATE_RISK
        )
        if fragment is not None:
            return env.build(
                tool, results.forbidden(gate, forbidden.SHELL_FRAGMENT, "cited", sanitize_path(tool, fragment))
            )
        if tool == env.TOOL_CHECK_ACTION:
            rule = forbidden.check(args)
            if rule is not None:
                return env.build(tool, results.forbidden(gate, rule, "cited", "/action/verb"))
        # Stage 5: contract version.
        version = args.get("api_version")
        if not isinstance(version, str) or version != env.API_VERSION:
            return env.fail_closed(tool, gate, results.UNKNOWN_SCHEMA, "unknown-api-version", "/api_version")
        # Stage 6: input schema, then explicit timestamp parsing.
        bad = self._schema_path(tool, args)
        if bad is not False:
            return env.missing_precondition(tool, gate, "malformed-payload", bad)
        # Stage 7: expected ontology version, then expected bundle digest.
        pin = load_pin()
        expected = args.get("expected_ontology_version")
        if expected is not None and expected != pin["version"]:
            return env.fail_closed(
                tool, gate, results.UNKNOWN_SCHEMA, "ontology-version-mismatch", "/expected_ontology_version"
            )
        expected_digest = args.get("expected_bundle_digest")
        if expected_digest is not None and expected_digest != pin["bundle_digest"]:
            return env.fail_closed(
                tool, gate, results.UNKNOWN_SCHEMA, "bundle-digest-mismatch", "/expected_bundle_digest"
            )
        ctx = self._context(tool, args, gate)
        if tool == env.TOOL_PLAN_DIAGNOSTICS:
            return plan_diagnostics(ctx)
        if tool == env.TOOL_CHECK_CONFIG:
            return check_config(ctx)
        if tool == env.TOOL_CHECK_MANIFEST:
            return check_manifest(ctx)
        if tool == env.TOOL_CHECK_COMMAND:
            return check_command(ctx)
        if tool == env.TOOL_LOOKUP_FACT_FRAMES:
            return lookup_fact_frames(ctx)
        if tool == env.TOOL_LOOKUP_KB:
            return lookup_kb(ctx)
        if tool == env.TOOL_EVALUATE_RISK:
            return evaluate_risk(ctx)
        if tool == env.TOOL_CHECK_ACTION:
            return self._check_action(ctx)
        raise EvaluationError

    @staticmethod
    def _schema_path(tool: str, args: dict[str, Any]) -> str | None | bool:
        """``False`` when valid, else the sanitised path (``None`` = whole request)."""
        errors = list(input_validator(tool).iter_errors(args))
        if errors:
            def sort_key(error: Any) -> tuple[Any, ...]:
                return (len(error.absolute_path), tuple(str(p) for p in error.absolute_path), str(error.validator))

            first = min(errors, key=sort_key)
            segments = list(first.absolute_path)
            if first.validator in ("additionalProperties", "unevaluatedProperties"):
                segments.append("*")
            return sanitize_path(tool, segments)
        if tool in env.KB_TOOLS:
            return False  # no evidence, no timestamps
        for index, fact in enumerate(args.get("evidence", [])):
            if parse_timestamp(fact["observed_at"]) is None:
                return sanitize_path(tool, ["evidence", index, "observed_at"])
        return False

    def _check_action(self, ctx: Context) -> dict[str, Any]:
        args, ont = ctx.args, ctx.ontology
        action = args["action"]
        target = args["target"]
        action_id = action.get("id")
        verb = action.get("verb")
        base: dict[str, Any] = {}
        if action_id is not None:
            # Stage 8.
            info = ont.actions.get(action_id)
            if info is None:
                return env.missing_precondition(ctx.tool, ctx.gate, "unknown-action", "/action/id")
            base = {
                "action_id": action_id,
                "required_collectors": list(info.required_collectors),
                "action_preconditions": list(info.preconditions),
            }
            # Stage 9a.
            kinds = declared_target_kinds(action_id)
            if kinds is not None and target["kind"] not in kinds:
                return env.missing_precondition(ctx.tool, ctx.gate, "target-kind-mismatch", "/target/kind", **base)
            # Stage 9b.
            verbs = verb_set(action_id)
            if verb is not None and verb not in verbs:
                return env.missing_precondition(ctx.tool, ctx.gate, "action-verb-mismatch", "/action/verb", **base)
            # Stage 9c.
            if ISR_COLLECTOR in info.required_collectors and "kafka_cluster" not in target:
                return env.missing_precondition(ctx.tool, ctx.gate, "malformed-payload", "/target/kafka_cluster", **base)
        else:
            verbs = (verb,)
        # Stage 10.
        decided = check_ownership(ctx, verbs, base)
        if decided is not None:
            return decided
        # Stage 11.
        if action_id is None:
            return env.missing_precondition(ctx.tool, ctx.gate, "unknown-action", "/action/verb")
        # Stage 12.
        return check_preconditions(ctx, action_id, base)
