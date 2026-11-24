"""Run synthetic tests without collecting local or remote hardware."""

import argparse
from pathlib import Path
import unittest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    directory = Path(__file__).parent
    suite = unittest.defaultTestLoader.discover(
        str(directory), pattern='test_*.py', top_level_dir=str(directory.parent))
    result = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
    return int(not result.wasSuccessful())


if __name__ == '__main__':
    raise SystemExit(main())
