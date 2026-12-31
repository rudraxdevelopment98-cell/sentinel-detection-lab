import argparse
import sys

from lab import ai, arm, coverage, evaluate, generate, incidents, investigate, kusto, rules, runner, summarise


def validate(args):
    results = rules.validate_all()
    for name, problems in results.items():
        for problem in problems:
            print(f"{name}: {problem}")
    bad = sum(bool(problems) for problems in results.values())
    unfinished = sum(rules.is_unfinished(name, rule) for name, rule in rules.load_rules().items())
    print(f"{len(results)} rule files, {bad} with problems, {unfinished} unfinished owner parts")
    return bad > 0


def generate_data(args):
    print(f"wrote {generate.write_all()} files under tests/data")
    print(f"wrote data for {incidents.write_all()} cases under investigations")


def test(args):
    loaded = rules.load_rules()
    names = args.rules or list(loaded)
    unknown = [name for name in names if name not in loaded]
    if unknown:
        raise SystemExit(f"no such rule: {', '.join(unknown)}")
    kusto.create_tables()
    results = [runner.test_rule(name, loaded[name]) for name in names]
    print(runner.format_table(results, ["rule", "attack", "benign", "result"]))
    for result in results:
        if result["result"] == "FAIL":
            print(f"\n{result['rule']}: {result['problem']}")
    return any(result["result"] == "FAIL" for result in results)


def write_coverage(args):
    coverage.write_all()
    print("wrote docs/COVERAGE.md and docs/attack-layer.json")


def run_investigation(args):
    for result in investigate.write_case(args.case):
        print(f"{result['id']} {result['name']}: {len(result['rows'])} rows")


def write_summary(args):
    path, rejected = summarise.write_summary(args.case, ai.ask if args.ai else None)
    print(f"wrote {path.relative_to(rules.ROOT)}, {len(rejected)} sentences rejected")


def evaluate_summaries(args):
    print(runner.format_table(evaluate.evaluate(), ["case", "version", "correct", "missed", "unsupported", "words"]))


def export_arm(args):
    count = arm.write(rules.ROOT / "build" / "sentinel-rules.json")
    print(f"wrote build/sentinel-rules.json with {count} rules, all disabled")


def main():
    parser = argparse.ArgumentParser(prog="python -m lab")
    commands = parser.add_subparsers(required=True, metavar="command")

    def add(name, function, help_text):
        command = commands.add_parser(name, help=help_text)
        command.set_defaults(function=function)
        return command

    add("validate", validate, "check every rule file against the Sentinel rule schema")
    add("generate", generate_data, "rebuild the synthetic test data")
    add("test", test, "run the rules in Kusto against attack and benign data").add_argument("rules", nargs="*")
    add("coverage", write_coverage, "rebuild the ATT&CK coverage table and Navigator layer")
    add("investigate", run_investigation, "run the queries of a case and update its report").add_argument("case")
    command = add("summarise", write_summary, "draft a timeline and summary from the saved results of a case")
    command.add_argument("case")
    command.add_argument("--ai", action="store_true", help="use the Anthropic API (costs money, off by default)")
    add("export-arm", export_arm, "write the finished rules as an ARM template (docs/DEPLOY.md)")
    add("eval-summary", evaluate_summaries, "compare the summaries with the known facts of each case")

    args = parser.parse_args()
    try:
        return int(bool(args.function(args)))
    except (kusto.KustoError, ai.AIError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    sys.exit(main())
