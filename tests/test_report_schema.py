import io
import json
import unittest
from contextlib import redirect_stdout

from puncover import collector
from puncover.collector import Collector
from puncover.report_schema import (
    SCHEMA_PATH,
    Report,
    TagEntry,
    generate_schema,
)


class TestSchemaInSync(unittest.TestCase):
    """Verify the committed schema.json matches the current Pydantic models."""

    def test_committed_schema_matches_models(self):
        committed = json.loads(SCHEMA_PATH.read_text())
        generated = generate_schema()
        self.assertEqual(
            committed,
            generated,
            "report_schema.json is out of sync with the Pydantic models. "
            "Run `python -m puncover.report_schema` to regenerate it.",
        )


class TestSchemaValidatesOutput(unittest.TestCase):
    """Verify that report output actually conforms to the schema."""

    def _make_report(self, entries, report_type="json"):
        from puncover.backtrace_helper import BacktraceHelper

        cc = Collector(None)
        thread_fn = cc.add_symbol(
            "thread_fn", "0x0001", type=collector.TYPE_FUNCTION, stack_size=10
        )
        callee_fn = cc.add_symbol(
            "callee_fn", "0x0002", type=collector.TYPE_FUNCTION, stack_size=20
        )
        thread_fn[collector.DISPLAY_NAME] = "thread_fn"
        callee_fn[collector.DISPLAY_NAME] = "callee_fn"
        cc.enhance_call_tree()
        cc.add_function_call(thread_fn, callee_fn)

        h = BacktraceHelper(cc)
        for f in cc.all_functions():
            h.deepest_callee_tree(f)
            h.deepest_caller_tree(f)

        return cc.report_max_static_stack_usages_from_function_names(entries, report_type)

    def test_report_output_valid_against_schema(self):
        stack_report = self._make_report(["thread_fn:::64"])

        # Build a full tagged report dict as puncover.py would write it
        report_data = {
            "ci_build_42": TagEntry(
                timestamp="2024-01-01T00:00:00",
                stack_report=stack_report,  # type: ignore[arg-type]
            ).model_dump()
        }

        # model_validate parses and raises ValidationError if structure is wrong
        Report.model_validate(report_data)

    def test_report_output_without_stack_limit_is_valid(self):
        stack_report = self._make_report(["thread_fn"])

        report_data = {
            "no_tag": TagEntry(
                timestamp="2024-01-01T00:00:00",
                stack_report=stack_report,  # type: ignore[arg-type]
            ).model_dump(exclude_none=True)
        }

        Report.model_validate(report_data)

    def test_report_without_stack_report_is_valid(self):
        report_data = {
            "no_tag": {"timestamp": "2024-01-01T00:00:00"},
        }
        Report.model_validate(report_data)

    def test_function_call_tree_diagnostics_are_exported(self):
        from puncover.backtrace_helper import BacktraceHelper

        cc = Collector(None)
        caller = cc.add_symbol("caller", "00000100", size=4, type=collector.TYPE_FUNCTION)
        callee = cc.add_symbol("callee", "00000200", size=4, type=collector.TYPE_FUNCTION)
        callee[collector.PERFORMS_INDIRECT_CALL] = True
        callee[collector.STACK_QUALIFIERS] = "dynamic"
        cc.enhance_call_tree()
        cc.add_function_call(caller, callee)
        BacktraceHelper(cc).deepest_callee_tree(caller)

        export = {}
        output = io.StringIO()
        with redirect_stdout(output):
            cc.prepare_report_for_json_export(export)

        self.assertNotIn("unknown key", output.getvalue())
        exported_caller = next(fn for fn in export["functions"] if fn["name"] == "caller")
        for key in (
            collector.UNRESOLVED_CALLS_IN_CALL_TREE,
            collector.MISSING_STACKSIZE_IN_CALL_TREE,
            collector.UNBOUND_STACKSIZE_IN_CALL_TREE,
        ):
            self.assertEqual(1, exported_caller[key])

        report = Report.model_validate({"build": {"timestamp": "2024-01-01", **export}})
        caller_model = next(fn for fn in report.root["build"].functions if fn.name == "caller")
        self.assertEqual(1, caller_model.unresolved_calls_in_call_tree)
        self.assertEqual(1, caller_model.missing_stacksize_in_call_tree)
        self.assertEqual(1, caller_model.unbound_stacksize_in_call_tree)
