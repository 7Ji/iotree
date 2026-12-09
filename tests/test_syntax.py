"""Check the executable against the minimum supported Python grammar."""

import ast
from pathlib import Path
import sys
import unittest


class SyntaxTests(unittest.TestCase):
    def test_python37_grammar(self):
        executable = Path(__file__).resolve().parent.parent / 'iotree.py'
        source = executable.read_bytes()
        if sys.version_info[:2] == (3, 7):
            ast.parse(source, filename=str(executable))
        else:
            ast.parse(source, filename=str(executable), feature_version=(3, 7))
