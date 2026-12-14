#!/usr/bin/env python3
# Copyright (c) 2026 Amr Hamdy
# SPDX-License-Identifier: MIT

"""Entry point for the prebuilt trial demo binaries.

The binaries in the demo release are this file frozen with PyInstaller. Running
it from a checkout works too:

    python3 -m pip install .
    python3 demo.py

It prints one line per check and a final DEMO RESULT line, and exits 0 only
when every check passed.
"""

from xzprv_pq.demo import main

if __name__ == "__main__":
    raise SystemExit(main())
