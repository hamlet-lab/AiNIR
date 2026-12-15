"""Repository conformance suites behind ``ainir conformance <suite>``.

Each module backs one ``ainir conformance`` subcommand and exposes a single
``run_<suite>_suite(out_dir)`` entry point. Suites that read repository
fixtures (examples, golden traces, the negative corpus) resolve them from the
source checkout, so they work from any working directory.

These modules are repository tooling, not part of the stable Python contract
surface listed in ``docs/v1_api_surface.md``.
"""
