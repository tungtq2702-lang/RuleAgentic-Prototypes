"""Extract a Sigma YAML block from model output and validate it with PySigma."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

import jsonschema
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.rule import SigmaDetection, SigmaRule  # pyright: ignore[reportMissingTypeStubs]
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode


@dataclass(frozen=True)
class _ExtractedYaml:
    text: str
    first_line: int
    last_line: int


@dataclass(frozen=True)
class ValidationResult:
    status: Literal["Rule Valid", "Rule Invalid"]
    details: str

    def __str__(self) -> str:
        return f"Status: {self.status}\n{self.details}"


class _ExtractionError(ValueError):
    pass


_SCHEMA_PATH = Path(__file__).parent / "schemas" / "sigma-detection-rule-schema.json"
_SIGMA_SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
_SIGMA_SCHEMA_VALIDATOR = Draft202012Validator(
    _SIGMA_SCHEMA,
    format_checker=FormatChecker(),
)

type _JsonValue = str | int | float | bool | list[_JsonValue] | dict[str, _JsonValue] | None
type _SigmaDetectionDefinition = (
    Mapping[str, object] | list[int | float | str | bool | None] | float | str | bool | None
)


_SIGMA_ERROR_FIELDS = {
    "SigmaAuthorError": "author",
    "SigmaConditionError": "detection.condition",
    "SigmaDateError": "date",
    "SigmaDescriptionError": "description",
    "SigmaDetectionError": "detection",
    "SigmaFalsePositivesError": "falsepositives",
    "SigmaFieldsError": "fields",
    "SigmaIdentifierError": "id",
    "SigmaLevelError": "level",
    "SigmaLicenseError": "license",
    "SigmaLogsourceError": "logsource",
    "SigmaModifiedError": "modified",
    "SigmaModifierError": "detection",
    "SigmaNameError": "name",
    "SigmaReferencesError": "references",
    "SigmaRelatedError": "related",
    "SigmaStatusError": "status",
    "SigmaTagError": "tags",
    "SigmaTitleError": "title",
}

_PY_SIGMA_SCHEMA_DUPLICATES = {
    "SigmaAuthorError": "author",
    "SigmaDateError": "date",
    "SigmaDescriptionError": "description",
    "SigmaFalsePositivesError": "falsepositives",
    "SigmaIdentifierError": "id",
    "SigmaLevelError": "level",
    "SigmaLogsourceError": "logsource",
    "SigmaModifiedError": "modified",
    "SigmaReferencesError": "references",
    "SigmaStatusError": "status",
    "SigmaTagError": "tags",
    "SigmaTitleError": "title",
    "SigmaConditionError": "detection.condition",
}


def _field_lines(root: Node) -> dict[tuple[str, ...], int]:
    locations: dict[tuple[str, ...], int] = {}

    def visit(node: Node, path: tuple[str, ...], line: int | None = None) -> None:
        locations[path] = line if line is not None else node.start_mark.line + 1
        if isinstance(node, MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, ScalarNode):
                    visit(
                        value_node,
                        (*path, key_node.value),
                        key_node.start_mark.line + 1,
                    )
        elif isinstance(node, SequenceNode):
            for index, child in enumerate(node.value):
                visit(child, (*path, str(index)))

    visit(root, ())
    return locations


def _error_field(error: SigmaError) -> str:
    return _SIGMA_ERROR_FIELDS.get(type(error).__name__, "Sigma rule")


def _field_location(
    field: str,
    field_lines: dict[tuple[str, ...], int],
    first_line: int,
) -> str:
    path = tuple(field.split("."))
    if path in field_lines:
        return f"field `{field}`, line {first_line + field_lines[path] - 1}"

    for parent_length in range(len(path) - 1, 0, -1):
        parent = path[:parent_length]
        if parent in field_lines:
            line = first_line + field_lines[parent] - 1
            parent_name = ".".join(parent)
            return f"field `{field}` missing (parent `{parent_name}` at line {line})"

    root_line = first_line + field_lines.get((), 1) - 1
    return f"field `{field}` missing (rule starts at line {root_line})"


def _condition_location(
    field_lines: dict[tuple[str, ...], int],
    first_line: int,
    condition_index: int = 0,
) -> str:
    condition_path = ("detection", "condition")
    indexed_path = (*condition_path, str(condition_index))
    line = field_lines.get(indexed_path, field_lines.get(condition_path))
    if line is not None:
        return f"field `detection.condition`, line {first_line + line - 1}"
    return _field_location("detection.condition", field_lines, first_line)


def _schema_error_location(
    error: jsonschema.ValidationError,
    field_lines: dict[tuple[str, ...], int],
    first_line: int,
) -> str:
    path = tuple(str(part) for part in error.absolute_path)
    required_value = error.validator_value
    instance_value = cast(object, error.instance)
    if (
        error.validator == "required"
        and isinstance(required_value, list)
        and isinstance(instance_value, dict)
    ):
        required = cast(list[str], required_value)
        instance = cast(dict[str, _JsonValue], instance_value)
        missing = [key for key in required if key not in instance]
        if missing:
            field = ".".join((*path, missing[0]))
            return _field_location(field, field_lines, first_line)
    if not path:
        return f"rule, line {first_line}"

    field = ".".join(path)
    if path in field_lines:
        return f"field `{field}`, line {first_line + field_lines[path] - 1}"
    return _field_location(field, field_lines, first_line)

def _location_parts(location: str, fallback_line: int) -> tuple[int, str]:
    field_match = re.search(r"field `([^`]+)`", location)
    line_match = re.search(r"\bline (\d+)", location)
    field = field_match.group(1) if field_match else "Sigma rule"
    line = int(line_match.group(1)) if line_match else fallback_line
    return line, field


def _extract_yaml(raw_input: str) -> _ExtractedYaml:
    lines = raw_input.splitlines(keepends=True)
    line_text = [line.rstrip("\r\n") for line in lines]
    fence_indexes = [index for index, line in enumerate(line_text) if "```" in line]

    if not fence_indexes:
        if not raw_input.strip():
            raise _ExtractionError("input does not contain YAML")
        return _ExtractedYaml(raw_input, 1, max(1, len(line_text)))

    if len(fence_indexes) != 2:
        raise _ExtractionError("expected one complete YAML code fence")

    opening_index, closing_index = fence_indexes
    opening = line_text[opening_index].strip().casefold()
    closing = line_text[closing_index].strip()
    if opening not in {"```yaml", "```yml"} or closing != "```":
        raise _ExtractionError("expected a standalone ```yaml ... ``` block")

    offsets: list[int] = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line)

    yaml_start = offsets[opening_index] + len(lines[opening_index])
    yaml_end = offsets[closing_index]
    yaml_text = raw_input[yaml_start:yaml_end]
    if not yaml_text.strip():
        raise _ExtractionError("YAML code fence is empty")

    return _ExtractedYaml(
        yaml_text,
        first_line=opening_index + 2,
        last_line=closing_index,
    )


def validate_rule(raw_input: str) -> ValidationResult:
    """Validate the extracted YAML without rewriting or reconstructing the rule."""
    try:
        extracted = _extract_yaml(raw_input)
    except _ExtractionError as exc:
        return ValidationResult("Rule Invalid", f"Input extraction error: {exc}")

    try:
        yaml_root = cast(
            Node | None,
            yaml.compose(  # pyright: ignore[reportUnknownMemberType]
                extracted.text,
                Loader=yaml.SafeLoader,
            ),
        )
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is None:
            error_location = "YAML syntax, line unavailable"
        else:
            line = extracted.first_line + mark.line
            error_location = f"line {line}, column {mark.column + 1}, field `YAML syntax`"
        return ValidationResult("Rule Invalid", f"{error_location}: YAML parse error: {exc}")

    if yaml_root is None:
        return ValidationResult("Rule Invalid", "YAML document is empty")

    field_lines = _field_lines(yaml_root)
    rule_data = cast(_JsonValue, yaml.safe_load(extracted.text))
    diagnostics: list[tuple[int, int, str, str]] = []
    schema_errors = list(
        _SIGMA_SCHEMA_VALIDATOR.iter_errors(rule_data)  # pyright: ignore[reportUnknownMemberType]
    )
    schema_error_fields: set[str] = set()
    for error in schema_errors:
        error_location = _schema_error_location(error, field_lines, extracted.first_line)
        line, field = _location_parts(error_location, extracted.first_line)
        schema_error_fields.add(field)
        diagnostics.append((line, 0, field, error.message))

    invalid_id_type = isinstance(rule_data, dict) and "id" in rule_data and not isinstance(
        rule_data["id"], str
    )
    collection: SigmaCollection | None = None
    notes: list[str] = []
    if invalid_id_type:
        notes.append(
            "Full-rule PySigma validation skipped because `id` is not a string; "
            "independent detection checks were still attempted."
        )
        detection = rule_data.get("detection") if isinstance(rule_data, dict) else None
        if isinstance(detection, dict):
            for identifier, definition in detection.items():
                if identifier == "condition":
                    continue
                if isinstance(definition, list) and not all(
                    isinstance(item, int | float | str | bool) or item is None
                    for item in definition
                ):
                    continue
                if not isinstance(definition, dict | list | str | int | float | bool) and (
                    definition is not None
                ):
                    continue
                try:
                    SigmaDetection.from_definition(cast(_SigmaDetectionDefinition, definition))
                except SigmaError as exc:
                    field = f"detection.{identifier}"
                    error_location = _field_location(field, field_lines, extracted.first_line)
                    line, field_name = _location_parts(error_location, extracted.first_line)
                    diagnostics.append((line, 1, field_name, str(exc)))
    else:
        try:
            collection = SigmaCollection.from_yaml(extracted.text, collect_errors=True)
        except (AttributeError, TypeError, ValueError) as exc:
            notes.append(
                "PySigma stopped before completing semantic validation: "
                f"{type(exc).__name__}: {exc}"
            )
        else:
            for error in collection.errors:
                field = _error_field(error)
                duplicate_field = _PY_SIGMA_SCHEMA_DUPLICATES.get(type(error).__name__)
                if duplicate_field in schema_error_fields:
                    continue
                error_location = _field_location(field, field_lines, extracted.first_line)
                line, field_name = _location_parts(error_location, extracted.first_line)
                diagnostics.append((line, 1, field_name, str(error)))

            condition_errors: list[tuple[int, str, str]] = []
            for rule in collection.rules:
                if not isinstance(rule, SigmaRule):
                    continue
                if rule.errors:
                    continue
                for index, condition in enumerate(
                    rule.detection.parsed_condition  # pyright: ignore[reportUnknownMemberType]
                ):
                    try:
                        condition.parse()
                    except SigmaError as exc:
                        error_location = _condition_location(
                            field_lines,
                            extracted.first_line,
                            index,
                        )
                        line, field_name = _location_parts(error_location, extracted.first_line)
                        condition_errors.append((line, field_name, str(exc)))
            diagnostics.extend(
                (line, 2, field_name, message)
                for line, field_name, message in condition_errors
            )

    if diagnostics:
        diagnostics.sort(key=lambda item: (item[0], item[1]))
        rendered = "\n".join(
            f"- line {line}, field `{field}`: {message}"
            for line, _, field, message in diagnostics
        )
        details = (
            f"{len(diagnostics)} validation error{'s' if len(diagnostics) != 1 else ''} "
            f"(ordered by source line):\n{rendered}"
        )
        if notes:
            details += "\nNotes:\n" + "\n".join(f"- {note}" for note in notes)
        return ValidationResult("Rule Invalid", details)

    if notes:
        return ValidationResult("Rule Invalid", "Validation incomplete:\n" + "\n".join(notes))

    assert collection is not None
    if not collection.rules:
        return ValidationResult("Rule Invalid", "PySigma found no Sigma rules")

    count = len(collection.rules)
    return ValidationResult(
        "Rule Valid",
        f"PySigma parsed {count} Sigma rule{'s' if count != 1 else ''}",
    )


if __name__ == "__main__":
    input_path = Path(__file__).with_name("validator_test_rule.yaml")
    rule_input = input_path.read_text(encoding="utf-8")
    print(f"=== {input_path.name} ===")
    print(validate_rule(rule_input))
