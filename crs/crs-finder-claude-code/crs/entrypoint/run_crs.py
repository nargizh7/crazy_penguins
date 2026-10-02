#!/usr/bin/env python3
"""Launch the Finder with the supervised controller as the default path."""
import os

# The legacy path remains available only for the matched R-48/R-56 control.
if os.environ.get("CRS_SUPERVISED_CONTROLLER", "true").lower() in {"1", "true", "yes", "on"}:
    from crs.src.supervised_workflow import main
else:
    from crs.src.single_agent_workflow import main

if __name__ == "__main__":
    main()
