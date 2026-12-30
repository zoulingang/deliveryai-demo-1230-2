"""Read-only preflight for the final AFR submission and its frozen Turn attachment."""

import argparse
import json
import math
import re
from pathlib import Path


MAX_OUTPUT_BYTES = 8 * 1024 * 1024
RESULT = ("business_result",)
PAYLOAD = (*RESULT, "payload")
RAW = (*PAYLOAD, "RawReportJSON")
COUNTS = ("Total", "ApplicableTotal", "Passed", "Failed", "Unknown",
          "Skipped", "NotApplicable", "Waived")


def pointer(path):
    return "#" + "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in path)


class InvalidReport(ValueError):
    def __init__(self, path, reason):
        super().__init__(f"{pointer(path)}: {reason}")


class ObjectPairs(list):
    pass


def decode(text, path=()):
    def materialize(node, at):
        if isinstance(node, ObjectPairs):
            result = {}
            for key, value in node:
                if key in result:
                    raise InvalidReport((*at, key), "duplicate JSON key")
                if any(0xD800 <= ord(c) <= 0xDFFF for c in key):
                    raise InvalidReport(at, "JSON object key has an invalid Unicode surrogate")
                result[key] = materialize(value, (*at, key))
            return result
        if isinstance(node, list):
            return [materialize(value, (*at, i)) for i, value in enumerate(node)]
        if isinstance(node, float) and not math.isfinite(node):
            raise InvalidReport(at, "invalid or non-finite JSON number")
        if isinstance(node, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in node):
            raise InvalidReport(at, "invalid Unicode surrogate")
        return node

    try:
        return materialize(json.loads(text, object_pairs_hook=ObjectPairs), path)
    except json.JSONDecodeError as exc:
        raise InvalidReport(path, f"{exc.msg} (line {exc.lineno}, column {exc.colno})") from exc
    except UnicodeDecodeError as exc:
        raise InvalidReport(path, "invalid UTF-8") from exc
    except RecursionError as exc:
        raise InvalidReport(path, "JSON nesting is too deep") from exc


def schema_error(error, prefix):
    path = (*prefix, *error.absolute_path)
    if error.validator == "required":
        missing = next(key for key in error.validator_value if key not in error.instance)
        return InvalidReport((*path, missing), "required field is missing")
    if error.validator == "type":
        return InvalidReport(path, f"expected JSON type {error.validator_value}")
    if error.validator == "enum":
        return InvalidReport(path, f"expected one of {error.validator_value}")
    if error.validator == "const":
        return InvalidReport(path, f"expected {error.validator_value!r}")
    if error.validator == "additionalProperties":
        extra = sorted(error.instance.keys() - error.schema.get("properties", {}).keys())
        if extra:
            return InvalidReport((*path, extra[0]), "field is not allowed by the frozen schema")
    return InvalidReport(path, f"violates frozen schema constraint {error.validator} ({error.validator_value})"
                         if isinstance(error.validator_value, (int, float, str))
                         else f"violates frozen schema constraint {error.validator}")


def validate_schema(output, schema, validator_class):
    from referencing import Registry, exceptions

    validator_class.check_schema(schema)
    validator = validator_class(schema, registry=Registry(), format_checker=validator_class.FORMAT_CHECKER)
    decoded_schema = {}
    for field, ref in schema["x-decoded-json-fields"].items():
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise InvalidReport(("Contract", "ResultSchemaJSON"), "expected a local decoded-field schema reference")
        decoded_schema[field] = validator.evolve(schema={**schema, "$ref": ref})

    def check(value, current, at):
        try:
            error = next(current.iter_errors(value), None)
        except exceptions.Unresolvable as exc:
            raise InvalidReport(("Contract", "ResultSchemaJSON"), "unresolvable schema reference; remote lookup is disabled") from exc
        if error:
            raise schema_error(error, at)

    def walk(value, at):
        if isinstance(value, list):
            return [walk(item, (*at, i)) for i, item in enumerate(value)]
        if isinstance(value, dict):
            result = {}
            for field, item in value.items():
                path = (*at, field)
                if field in decoded_schema:
                    if not isinstance(item, str):
                        raise InvalidReport(path, "expected a JSON-encoded string")
                    item = decode(item, path)
                    check(item, decoded_schema[field], path)
                result[field] = walk(item, path)
            return result
        return value

    check(output, validator, ())
    return walk(output, ())


def matches(actual, expected, at, source):
    if type(actual) is not type(expected) or actual != expected:
        raise InvalidReport(at, f"does not match {source}")


def integer_fields(obj, fields, at):
    for field in fields:
        if field in obj and (type(obj[field]) is not int or not -(2**31) <= obj[field] < 2**31):
            raise InvalidReport((*at, field), "expected a JSON integer in the signed 32-bit range")


def check_map(checks, at):
    result = {}
    for i, check in enumerate(checks):
        path = (*at, i)
        key = check["CheckId"]
        if key in result:
            raise InvalidReport((*path, "CheckId"), "duplicate check ID")
        criteria = {}
        for j, item in enumerate(check["Criteria"]):
            criterion_path = (*path, "Criteria", j)
            criterion_id = item["CriterionId"]
            if criterion_id in criteria:
                raise InvalidReport((*criterion_path, "CriterionId"), "duplicate criterion ID within this check")
            if "__REPLACE_" in item["Reason"]:
                raise InvalidReport((*criterion_path, "Reason"), "unfilled template placeholder")
            criteria[criterion_id] = item
        if "__REPLACE_" in check["Reason"]:
            raise InvalidReport((*path, "Reason"), "unfilled template placeholder")
        result[key] = {**check, "Criteria": criteria}
    return result


def validate_business(output, snapshot, contract):
    envelope = output["business_result"]
    payload = envelope["payload"]
    raw = payload["RawReportJSON"]
    for field in ("Version", "Kind", "BindingDigest"):
        key = {"Version": "version", "Kind": "kind", "BindingDigest": "binding_digest"}[field]
        matches(envelope[key], contract[field], (*RESULT, key), f"Contract.{field}")
    for field in ("CommitSHA", "SelectionDigest"):
        matches(payload[field], snapshot[field], (*PAYLOAD, field), f"Snapshot.{field}")
    matches(payload["SchemaVersion"], contract["SchemaVersion"], (*PAYLOAD, "SchemaVersion"), "Contract.SchemaVersion")
    for inner, outer in (("commit_sha", "CommitSHA"), ("schema_version", "SchemaVersion"),
                         ("execution_status", "ExecutionStatus")):
        matches(raw[inner], payload[outer], (*RAW, inner), f"payload.{outer}")
    matches(raw["kind"], envelope["kind"], (*RAW, "kind"), "business_result.kind")

    outer_checks = check_map(payload["CheckResults"], (*PAYLOAD, "CheckResults"))
    inner_checks = check_map(raw["check_results"], (*RAW, "check_results"))
    if outer_checks.keys() != inner_checks.keys():
        raise InvalidReport((*RAW, "check_results"), "check IDs differ from payload.CheckResults")
    for i, check in enumerate(raw["check_results"]):
        key = check["CheckId"]
        if inner_checks[key] != outer_checks[key]:
            raise InvalidReport((*RAW, "check_results", i), "check or criterion facts differ from payload.CheckResults")
    matches(raw["verification_execution"], payload["VerificationExecutionJSON"],
            (*RAW, "verification_execution"), "payload.VerificationExecutionJSON")

    summary = raw["summary"]
    integer_fields(summary, (*COUNTS, "ScoreTotal", "ConfigSkipped", "TodoExcluded"), (*RAW, "summary"))
    if "SatisfactionRate" in summary and type(summary["SatisfactionRate"]) not in (int, float):
        raise InvalidReport((*RAW, "summary", "SatisfactionRate"), "expected a JSON number")
    if "ScoreStatus" in summary and not isinstance(summary["ScoreStatus"], str):
        raise InvalidReport((*RAW, "summary", "ScoreStatus"), "expected a string")

    maturity = raw["maturity"]
    at = (*RAW, "maturity")
    for field in ("AssessmentStatus", "RuleVersion"):
        value = maturity[field]
        if not isinstance(value, str) or not value.strip() or "__REPLACE_" in value:
            raise InvalidReport((*at, field), "expected a non-empty value with no template placeholder")
    assessed = maturity["AssessmentStatus"] == "assessed"
    if maturity.get("Level", "") not in (("L1", "L2", "L3", "L4") if assessed else ("", "L1", "L2", "L3", "L4", "L5")):
        raise InvalidReport((*at, "Level"), "assessed results require L1 to L4; otherwise omit Level or use a defined level")
    for field in ("SnapshotDigest", "AssessmentObjectJSON", "EvaluatedAt", "ApplicabilityDigest"):
        if field in maturity and not isinstance(maturity[field], str):
            raise InvalidReport((*at, field), "expected a string")
    if "Limitations" in maturity and (not isinstance(maturity["Limitations"], list) or
                                      any(not isinstance(item, str) for item in maturity["Limitations"])):
        raise InvalidReport((*at, "Limitations"), "expected an array of strings")
    for i, level in enumerate(maturity.get("Levels", [])):
        path = (*at, "Levels", i)
        integer_fields(level, ("Total", "ApplicableTotal", "Passed", "RequiredTotal",
                               "RequiredPassed", "AdditionalSatisfiedRequired"), path)
        for key, expected in (("Status", str), ("Eligible", bool), ("Exclusions", list),
                              ("UnmetCheckIds", list), ("RequiredUnmetCheckIds", list)):
            if key in level and not isinstance(level[key], expected):
                raise InvalidReport((*path, key), f"expected {expected.__name__}")
    if "Groups" in maturity:
        if not isinstance(maturity["Groups"], list):
            raise InvalidReport((*at, "Groups"), "expected an array")
        for i, group in enumerate(maturity["Groups"]):
            path = (*at, "Groups", i)
            if not isinstance(group, dict):
                raise InvalidReport(path, "expected an object")
            integer_fields(group, ("Total", "ApplicableTotal", "Assessed", "Passed", "Unassessed",
                                   "ScoreTotal", "ConfigSkipped", "TodoExcluded", "RequiredTotal", "RequiredPassed"), path)
    seen = set()
    for i, goal in enumerate(raw.get("stage_goals", [])):
        key = goal["Level"], goal["Stage"]
        if key in seen:
            raise InvalidReport((*RAW, "stage_goals", i), "duplicate Level + Stage; keep one goal per level and stage")
        seen.add(key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-input", required=True, type=Path, help="this Turn's afr-scan-input.json attachment")
    parser.add_argument("--result-file", required=True, type=Path, help="final JSON file passed to deliveryai afr submit")
    args = parser.parse_args()
    try:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
    except ImportError:
        parser.exit(1, "#: jsonschema 4.20+ (<5) is required in the Skill's Python environment\n")
    try:
        attachment = decode(args.scan_input.read_bytes(), ("scan-input",))
        contract, snapshot = attachment["Contract"], attachment["Snapshot"]
        limit = contract["MaxOutputBytes"]
        if type(limit) is not int or limit <= 0:
            raise InvalidReport(("Contract", "MaxOutputBytes"), "expected a positive byte limit")
        limit = min(limit, MAX_OUTPUT_BYTES)
        with args.result_file.open("rb") as report:
            data = report.read(limit + 1)
        if not data or len(data) > limit:
            raise InvalidReport((), f"result file must contain 1 to {limit} bytes")
        schema = decode(contract["ResultSchemaJSON"], ("Contract", "ResultSchemaJSON"))
        validate_business(validate_schema(decode(data), schema, Draft202012Validator),
                          snapshot, contract)
    except InvalidReport as exc:
        parser.exit(1, f"{exc}\n")
    except SchemaError:
        parser.exit(1, "#/Contract/ResultSchemaJSON: invalid frozen schema\n")
    except (OSError, KeyError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        parser.exit(1, f"#: unable to validate the attachment or result file ({type(exc).__name__})\n")
    print("AFR platform result preflight passed.")


if __name__ == "__main__":
    main()
