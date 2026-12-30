"""离线教学契约正反例；不验证业务服务或兼容性。"""
import json
from pathlib import Path

from jsonschema import Draft202012Validator


def main():
    schema = json.loads(Path(__file__).with_name('create-job.schema.json').read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    cases = [
        ('valid', {'ClientToken': 'retry-1', 'Input': 'hello'}, True),
        ('missing-input', {'ClientToken': 'retry-1'}, False),
        ('empty-token', {'ClientToken': '', 'Input': 'hello'}, False),
        ('wrong-type', {'ClientToken': 'retry-1', 'Input': 42}, False),
        ('unknown-field', {'ClientToken': 'retry-1', 'Input': 'hello', 'Admin': True}, False),
    ]
    for name, payload, expected in cases:
        if validator.is_valid(payload) != expected:
            raise SystemExit(f'FAIL request schema: {name}')
    print(f'PASS {len(cases)} request schema cases; service behavior not tested')


if __name__ == '__main__':
    main()
