import argparse
import sys

from lab import generate, kusto, rules, runner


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

    args = parser.parse_args()
    try:
        return int(bool(args.function(args)))
    except kusto.KustoError as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    sys.exit(main())
