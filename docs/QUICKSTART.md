# Five-minute quickstart

## 1. Install

```console
$ python3 -m venv .venv
$ . .venv/bin/activate
$ python -m pip install -e .
```

## 2. Scan the bundled benign corpus

```console
$ argus scan examples/logs/benign --min-severity medium
Summary
  no alerts
```

No alerts is the expected result: the benign corpus is a precision regression
fixture.

## 3. Scan the intrusion scenario

```console
$ argus scan examples/logs/attack --fail-on high
```

You should see 47 alerts covering 40 rules, including SSH brute force, a
successful login after failures, local account creation, cron persistence and a
reverse shell. Exit code is `1` because `--fail-on high` was tripped.

## 4. Generate an incident report

```console
$ argus scan examples/logs/attack --format html -o incident.html
$ argus scan examples/logs/attack --format sarif -o argus.sarif
```

## 5. Inspect the rule pack

```console
$ argus rules lint
$ argus rules show ARGUS-0001
$ argus attack-matrix
```

To write your own detection, start with `docs/WRITING_RULES.md` and validate it
with `argus rules lint`.
